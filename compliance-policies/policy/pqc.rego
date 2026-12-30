package pqc

import rego.v1

# ==============================================================================
# Post-Quantum Cryptography (PQC) & Strong Cryptography Policy
# ==============================================================================
# Evaluates:
#   1. cert-manager.io/v1 Certificate manifests (ECDSA P-384+ / Ed25519 + rotationPolicy: Always)
#   2. ingress-nginx TLS ConfigMaps (TLSv1.3-only + hybrid PQC X25519MLKEM768)
#   3. CycloneDX 1.6 CBOM files (cbom.cdx.json) for weak primitives & PQC readiness
# ==============================================================================

weak_crypto_regex := `\b(?:md5|sha-?1|rc4|3des|des-cbc|rsa-1024|rsa-2048|tls\s*1\.[012]|tlsv1\.[012])\b`

# ------------------------------------------------------------------------------
# 1. cert-manager Certificate PQC / Crypto-Agility Checks
# ------------------------------------------------------------------------------
deny contains msg if {
	input.kind == "Certificate"
	startswith(object.get(input, "apiVersion", ""), "cert-manager.io/")
	pk := object.get(input.spec, "privateKey", {})
	alg := upper(object.get(pk, "algorithm", "RSA"))
	alg == "RSA"
	msg := sprintf(
		"PQC-CERT-001: Certificate '%s' uses RSA. Migrate to ECDSA P-384 (size >= 384) or Ed25519 for PQC readiness.",
		[input.metadata.name],
	)
}

deny contains msg if {
	input.kind == "Certificate"
	startswith(object.get(input, "apiVersion", ""), "cert-manager.io/")
	pk := object.get(input.spec, "privateKey", {})
	alg := upper(object.get(pk, "algorithm", ""))
	alg == "ECDSA"
	size := object.get(pk, "size", 256)
	size < 384
	msg := sprintf(
		"PQC-CERT-001: Certificate '%s' uses ECDSA size %d (< 384). Minimum required is ECDSA P-384.",
		[input.metadata.name, size],
	)
}

deny contains msg if {
	input.kind == "Certificate"
	startswith(object.get(input, "apiVersion", ""), "cert-manager.io/")
	pk := object.get(input.spec, "privateKey", {})
	object.get(pk, "rotationPolicy", "") != "Always"
	msg := sprintf(
		"PQC-CERT-002: Certificate '%s' must set `spec.privateKey.rotationPolicy: Always` for crypto-agility.",
		[input.metadata.name],
	)
}

# ------------------------------------------------------------------------------
# 2. ingress-nginx TLS 1.3 + Hybrid PQC Key Exchange (X25519MLKEM768)
# ------------------------------------------------------------------------------
deny contains msg if {
	input.kind == "ConfigMap"
	protos := object.get(object.get(input, "data", {}), "ssl-protocols", "")
	protos != ""
	protos != "TLSv1.3"
	msg := sprintf(
		"PQC-TLS-001: ConfigMap '%s' sets ssl-protocols='%s'. Only 'TLSv1.3' is permitted.",
		[input.metadata.name, protos],
	)
}

deny contains msg if {
	input.kind == "ConfigMap"
	curves := object.get(object.get(input, "data", {}), "ssl-ecdh-curve", "")
	curves != ""
	not contains(curves, "X25519MLKEM768")
	msg := sprintf(
		"PQC-TLS-002: ConfigMap '%s' ssl-ecdh-curve='%s' must include hybrid PQC key exchange 'X25519MLKEM768'.",
		[input.metadata.name, curves],
	)
}

# ------------------------------------------------------------------------------
# 3. CycloneDX 1.6 CBOM (cbom.cdx.json) Weak Crypto & PQC Readiness Checks
# ------------------------------------------------------------------------------
deny contains msg if {
	input.bomFormat == "CycloneDX"
	some comp in object.get(input, "components", [])
	comp.type == "cryptographic-asset"
	desc := lower(sprintf("%s %s", [object.get(comp, "name", ""), object.get(comp, "description", "")]))
	regex.match(weak_crypto_regex, desc)
	msg := sprintf(
		"PQC-CBOM-001: CycloneDX CBOM asset '%s' references a prohibited weak/legacy cryptographic primitive.",
		[comp.name],
	)
}

warn contains msg if {
	input.bomFormat == "CycloneDX"
	some comp in object.get(input, "components", [])
	comp.type == "cryptographic-asset"
	props := object.get(comp, "cryptoProperties", {})
	alg_props := object.get(props, "algorithmProperties", {})
	prim := lower(object.get(alg_props, "primitive", ""))
	prim in {"signature", "key-agree", "pke"}
	name_l := lower(object.get(comp, "name", ""))
	not contains(name_l, "ml-kem")
	not contains(name_l, "ml-dsa")
	not contains(name_l, "mlkem")
	not contains(name_l, "slh-dsa")
	msg := sprintf(
		"PQC-CBOM-002: Classical asymmetric/KEX asset '%s' (%s) is not yet post-quantum; track migration to ML-KEM / ML-DSA.",
		[comp.name, prim],
	)
}
