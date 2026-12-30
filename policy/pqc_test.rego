package pqc

import rego.v1

test_p384_certificate_with_always_rotation_passes if {
	cert := {
		"apiVersion": "cert-manager.io/v1",
		"kind": "Certificate",
		"metadata": {"name": "guestbook-tls"},
		"spec": {
			"privateKey": {
				"algorithm": "ECDSA",
				"size": 384,
				"rotationPolicy": "Always",
			},
		},
	}
	count(deny) == 0 with input as cert
}

test_rsa_and_p256_certificates_denied if {
	rsa_cert := {
		"apiVersion": "cert-manager.io/v1",
		"kind": "Certificate",
		"metadata": {"name": "legacy-rsa"},
		"spec": {"privateKey": {"algorithm": "RSA", "size": 2048}},
	}
	count(deny) == 2 with input as rsa_cert

	p256_cert := {
		"apiVersion": "cert-manager.io/v1",
		"kind": "Certificate",
		"metadata": {"name": "weak-p256"},
		"spec": {"privateKey": {"algorithm": "ECDSA", "size": 256, "rotationPolicy": "Always"}},
	}
	count(deny) == 1 with input as p256_cert
}

test_pqc_tls_configmap_passes_and_legacy_denied if {
	good_cm := {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "ingress-nginx-controller"},
		"data": {
			"ssl-protocols": "TLSv1.3",
			"ssl-ecdh-curve": "X25519MLKEM768:X25519:secp384r1",
		},
	}
	count(deny) == 0 with input as good_cm

	bad_cm := {
		"apiVersion": "v1",
		"kind": "ConfigMap",
		"metadata": {"name": "legacy-nginx"},
		"data": {
			"ssl-protocols": "TLSv1.2 TLSv1.3",
			"ssl-ecdh-curve": "X25519:secp256r1",
		},
	}
	count(deny) == 2 with input as bad_cm
}

test_cbom_denies_weak_crypto_and_warns_non_pqc_asymmetric if {
	cbom := {
		"bomFormat": "CycloneDX",
		"components": [
			{
				"type": "cryptographic-asset",
				"name": "Legacy-SHA1-Hash",
				"description": "Uses SHA-1 digest",
			},
			{
				"type": "cryptographic-asset",
				"name": "ECDSA-P384",
				"description": "TLS leaf cert key",
				"cryptoProperties": {"algorithmProperties": {"primitive": "signature"}},
			},
		],
	}
	count(deny) == 1 with input as cbom
	count(warn) == 1 with input as cbom
}
