# Security Vulnerability Analysis Report

**Date:** 2026-01-06
**Repository:** Polymarket-Kalshi-Arbitrage-bot
**Overall Risk:** MODERATE-HIGH

---

## Executive Summary

This report identifies security vulnerabilities related to secret handling and potential credential hijacking vectors in the prediction market arbitrage trading system. While the codebase follows several security best practices (no hardcoded secrets, proper use of environment variables), there are critical issues that could lead to credential exposure.

---

## Critical & High Severity Vulnerabilities

### 1. 🔴 CRITICAL: Debug Logging Exposes RSA Signatures

**File:** `src/kalshi.rs:179,183`

```rust
tracing::debug!("[KALSHI-DEBUG] Signing message: {}", message);
// ...
tracing::debug!("[KALSHI-DEBUG] Signature (first 50 chars): {}...", &sig_b64[..50.min(sig_b64.len())]);
```

**Risk:** If DEBUG logging is enabled (via `RUST_LOG=debug`), the following is exposed:
- The exact message being signed (contains timestamp and API path)
- 50 characters of the base64-encoded RSA-PSS signature

**Attack Vector:** An attacker with access to log files (log aggregation systems, misconfigured cloud logging, log forwarding, container stdout) could:
1. Capture the signing message format to understand authentication scheme
2. Use partial signature information for cryptanalysis
3. Replay timing information for timing attacks

**Remediation:** Remove these debug statements entirely or replace with non-sensitive metadata.

---

### 2. 🔴 HIGH: No File Permission Validation for Private Key

**File:** `src/kalshi.rs:166-172`

```rust
let key_path = std::env::var("KALSHI_PRIVATE_KEY_PATH")
    .or_else(|_| std::env::var("KALSHI_PRIVATE_KEY_FILE"))
    .unwrap_or_else(|_| "kalshi_private_key.txt".to_string());
let private_key_pem = std::fs::read_to_string(&key_path)
```

**Risk:**
- Default private key file `kalshi_private_key.txt` is read without checking file permissions
- No validation that the file is not world-readable (0644 instead of 0600)
- On multi-user systems, other users could read the private key

**Attack Vector:**
1. Attacker gains limited shell access to the system
2. Reads world-readable private key file
3. Full impersonation of Kalshi account

**Remediation:** Add file permission check before reading:
```rust
#[cfg(unix)]
fn verify_key_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if (mode & 0o077) != 0 {
        anyhow::bail!("Private key has unsafe permissions: {:o}", mode & 0o777);
    }
    Ok(())
}
```

---

### 3. 🟠 HIGH: Ethereum Private Key in Memory

**File:** `src/main.rs:85-86`, `src/polymarket_clob.rs:413-414`

```rust
let poly_private_key = std::env::var("POLY_PRIVATE_KEY")
    .context("POLY_PRIVATE_KEY not set")?;
// Later parsed into wallet
let wallet = private_key.parse::<LocalWallet>()?.with_chain_id(chain_id);
```

**Risk:**
- Ethereum private key is stored in memory as a `String`
- Memory dumps, core dumps, or debugger access could expose the key
- Swap file could persist the key to disk

**Attack Vector:**
1. Attacker gains access to process memory (ptrace, /proc/<pid>/mem, core dump)
2. Searches memory for hex strings matching private key format
3. Complete control of Polygon wallet and funds

**Mitigation Recommendations:**
- Use `secrecy` crate for sensitive values (`Secret<String>`)
- Disable core dumps (`ulimit -c 0`)
- Use encrypted swap or disable swap
- Consider hardware wallet integration for production

---

### 4. 🟠 HIGH: Wallet Address Partially Logged

**File:** `src/main.rs:108`

```rust
info!("[POLYMARKET] Client ready for {}", &poly_funder[..10]);
```

**Risk:** Logs the first 10 characters of the wallet address. While not the private key, this:
- Reveals which wallet is being used for trading
- Could be used for targeted attacks on that specific address
- Enables correlation with on-chain activity

**Remediation:** Use more aggressive masking: `0x1234...5678`

---

## Medium Severity Issues

### 5. 🟡 MEDIUM: Incomplete .gitignore Patterns

**File:** `.gitignore`

**Current entries only protect specific filenames:**
```
.env
kalshi_private_key.txt
```

**Missing patterns that could contain secrets:**
```
*.pem
*.key
*.p12
.env.*
secrets.*
credentials.*
*_private_key*
*_secret*
```

**Risk:** Accidental commit of secrets with non-standard naming.

---

### 6. 🟡 MEDIUM: API Credentials Derived at Runtime

**File:** `src/main.rs:98-99`

```rust
let api_creds = poly_async_client.derive_api_key(0).await?;
let prepared_creds = PreparedCreds::from_api_creds(&api_creds)?;
```

**Risk:**
- API credentials are derived fresh on each startup using nonce=0
- If an attacker can intercept the derive-api-key response, they get full API access
- Using constant nonce=0 could be predictable

**Remediation:**
- Use random nonces
- Store derived credentials encrypted rather than re-deriving
- Implement credential rotation

---

### 7. 🟡 MEDIUM: HMAC Secret in Memory

**File:** `src/polymarket_clob.rs:48-53`

```rust
pub struct PreparedCreds {
    pub api_key: String,
    hmac_template: HmacSha256,
    // ...
}
```

**Risk:** The HMAC template contains the decoded API secret in memory, vulnerable to memory inspection.

---

## Low Severity Issues

### 8. 🟢 LOW: Error Messages Reveal Configuration

**File:** `src/kalshi.rs:170`

```rust
.with_context(|| format!("Failed to read private key from {}", key_path))?
```

**Risk:** Error messages reveal file paths, which could aid reconnaissance.

### 9. 🟢 LOW: Unencrypted Local Cache Files

**Files:** `positions.json`, `.discovery_cache.json`, `.clob_market_cache.json`

**Risk:** Contains trading position and market information stored unencrypted on disk.

---

## Security Best Practices Observed ✅

1. ✅ No hardcoded API keys, tokens, or secrets in source code
2. ✅ Uses `dotenvy` for environment variable loading
3. ✅ HTTPS for all API endpoints
4. ✅ `.env` files in `.gitignore`
5. ✅ Rate limiting with `governor` crate
6. ✅ Circuit breaker for risk management
7. ✅ Uses cryptographically secure random number generation

---

## Attack Scenarios

### Scenario A: Log Aggregation Compromise
1. Application runs with `RUST_LOG=debug`
2. Logs sent to centralized log management (ELK, CloudWatch, Splunk)
3. Attacker compromises log storage
4. Extracts RSA signing messages and partial signatures
5. Can forge API requests to Kalshi

### Scenario B: Server Compromise (Limited Access)
1. Attacker gains read access to server (e.g., via web vulnerability)
2. Reads `kalshi_private_key.txt` if permissions are 0644
3. Reads `.env` if present
4. Full account takeover on both platforms

### Scenario C: Memory Dump Attack
1. Attacker gains ability to dump process memory
2. Searches for `0x` prefix (Ethereum private key) or `-----BEGIN RSA PRIVATE KEY-----`
3. Extracts both Kalshi and Polymarket credentials

---

## Remediation Priority

| Priority | Issue | Effort | Impact |
|----------|-------|--------|--------|
| P0 | Remove debug logging of signatures | Low | Critical |
| P1 | Add file permission validation | Low | High |
| P1 | Use `secrecy` crate for sensitive values | Medium | High |
| P2 | Expand .gitignore patterns | Low | Medium |
| P2 | Mask wallet addresses in logs | Low | Medium |
| P3 | Implement credential rotation | High | Medium |
| P3 | Add encrypted storage for local cache | Medium | Low |

---

## Recommended Security Enhancements

### 1. Secrets Management
```bash
# Use environment variables from secure store
export KALSHI_API_KEY_ID="$(vault read -field=api_key secret/kalshi)"
export POLY_PRIVATE_KEY="$(vault read -field=private_key secret/polymarket)"
```

### 2. File Permission Check
```rust
fn ensure_secure_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            anyhow::bail!(
                "Insecure file permissions on {}: {:o} (expected 600)",
                path.display(),
                mode
            );
        }
    }
    Ok(())
}
```

### 3. Secure Memory Handling
```toml
# Add to Cargo.toml
secrecy = "0.8"
zeroize = "1.7"
```

```rust
use secrecy::{Secret, ExposeSecret};

struct SecureConfig {
    poly_private_key: Secret<String>,
    kalshi_api_key: Secret<String>,
}
```

---

## Conclusion

The codebase has **two critical issues** that could lead to credential hijacking:

1. **RSA signature logging** - easily exploitable if logs are accessible
2. **Missing file permission checks** - exploitable on shared systems

Immediate action should be taken on the P0/P1 items before running this in production with real funds.

---

*Report generated by security audit on 2026-01-06*
