# FSI Cryptographic & TLS Baseline

- **Minimum Protocol:** TLS 1.2 (TLS 1.3 required in strict mode)
- **Asymmetric Keys:** RSA >= 2048-bit or ECDSA >= P-256
- **Signatures:** SHA-256 or stronger (`SHA-1` and `MD5` prohibited)
- **Certificate Expiry:** Alert at `<= 30` days remaining; block on expired
- **PQC Migration Target:** Hybrid key exchange (`X25519MLKEM768` / `ML-KEM-768`)
