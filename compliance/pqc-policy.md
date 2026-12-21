# Post-Quantum Cryptography (PQC) Readiness & Encryption Policy

This document defines the cryptographic baseline and PQC migration posture for `guestbook-app` and `kargo-promotion-config`.

## 1. Current Cryptographic Posture & PQC Readiness

| Layer | Current Configuration | Quantum Resistance | PQC Upgrade Path |
| :--- | :--- | :--- | :--- |
| **External TLS Key Exchange** | TLS 1.3 + `X25519MLKEM768` (RFC 10024) via `ingress-nginx` (OpenSSL 3.5+) | **Hybrid PQC (Protected against harvest-now, decrypt-later)** | Pure ML-KEM-1024 when ecosystem mandates |
| **External TLS Symmetric Cipher** | `TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256` | **Quantum-safe (128-bit PQ security)** | No change required |
| **TLS Certificates (`cert-manager`)** | **ECDSA P-384** with `rotationPolicy: Always` (`charts/guestbook/templates/certificate.yaml`) | Strong classical baseline (192-bit classical) | Switch `privateKey.algorithm` to `MLDSA` (FIPS 204) once public ACME CAs & `cert-manager` graduate ML-DSA |
| **Artifact Signing (`Cosign`)** | Keyless Fulcio/Rekor OIDC (short-lived ephemeral certs) + SHA-256 digests | Low exposure (ephemeral keys); hashes safe | Add hybrid dual-signing with ML-DSA-65 (`--experimental-pqc` / Bundle v2) once Kyverno & Fulcio stabilize |
| **App CSRF & Cookies** | `secrets.token_urlsafe(32)` (256-bit CSPRNG), `hmac.compare_digest`, `ProxyFix` enforcing `Secure; HttpOnly; SameSite=Lax`, HSTS `preload` | **Quantum-safe** | No change required |
| **Git & Transport** | GitHub mirror uses **Git SHA-256** object format; OpenSSH 10+ uses `mlkem768x25519-sha256` | **Hybrid PQC (SSH) + SHA-256** | Enable signed Git commits on Kargo & developer workflows |
| **At-Rest Encryption** | Kubernetes `etcd` KMS v2 (`AES-256-GCM`) + KMS-encrypted `StorageClass` for PVCs | **Quantum-safe** | Rotate KMS KEKs on policy schedule |
| **In-Cluster East-West** | `NetworkPolicy` default-deny; pair with Cilium WireGuard / Istio mTLS (TLS 1.3 + `X25519MLKEM768`) | Hybrid PQC when mesh/CNI encryption enabled | Enable cluster-wide mTLS with OpenSSL 3.5+ / BoringSSL ML-KEM |

## 2. Verifying PQC TLS Handshakes in Production

1. **Verify `ingress-nginx` uses OpenSSL 3.5+:**
   ```bash
   kubectl exec -n ingress-nginx deployment/ingress-nginx-controller -- nginx -V 2>&1 | grep -i openssl
   ```
2. **Test hybrid `X25519MLKEM768` negotiation:**
   ```bash
   openssl s_client -connect guestbook.example.com:443 -servername guestbook.example.com \
     -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -E "Negotiated TLS1.3 group|Server Temp Key"
   ```
   Expected output: `Negotiated TLS1.3 group: X25519MLKEM768`.
3. **Audit adoption via NGINX logs:** `compliance/ingress-nginx-pqc-configmap.yaml` logs `$ssl_protocol $ssl_curve` on every request.
