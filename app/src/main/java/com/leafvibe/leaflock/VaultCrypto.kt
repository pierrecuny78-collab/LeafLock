package com.leafvibe.leaflock

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographie du coffre LeafLock, sans dépendance Android afin de pouvoir
 * être testée directement sur la JVM.
 *
 * Modèle d'enveloppe :
 * 1. une clé de coffre aléatoire de 256 bits chiffre tout le contenu ;
 * 2. le PIN dérive une clé PBKDF2-HMAC-SHA256 qui emballe cette clé ;
 * 3. VaultStore emballe ensuite le résultat avec une clé Android KeyStore.
 *
 * Sans le bon PIN, l'ouverture AES-GCM de la clé de coffre échoue : le PIN
 * n'est donc plus un simple verrou d'interface.
 */
object VaultCrypto {
    const val FORMAT_VERSION = 2
    const val PBKDF2_ITERATIONS = 600_000

    private const val MIN_ACCEPTED_ITERATIONS = 100_000
    private const val MAX_ACCEPTED_ITERATIONS = 2_000_000
    private const val SALT_BYTES = 32
    private const val VAULT_KEY_BYTES = 32
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private val VAULT_AAD = "LeafLock vault content v2".toByteArray(Charsets.UTF_8)

    data class WrappedVaultKey(
        val saltBase64: String,
        val iterations: Int,
        val ciphertextBase64: String,
    )

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

    fun createVaultKey(): ByteArray = randomBytes(VAULT_KEY_BYTES)

    fun wrapVaultKey(pin: String, vaultKey: ByteArray): WrappedVaultKey {
        require(vaultKey.size == VAULT_KEY_BYTES) { "Clé de coffre invalide" }
        val salt = randomBytes(SALT_BYTES)
        val saltBase64 = encode(salt)
        val kek = deriveKey(pin, salt, PBKDF2_ITERATIONS)
        return try {
            val ciphertext = encryptBytes(
                key = kek,
                plaintext = vaultKey,
                aad = wrapAad(saltBase64, PBKDF2_ITERATIONS),
            )
            WrappedVaultKey(saltBase64, PBKDF2_ITERATIONS, encode(ciphertext))
        } finally {
            kek.fill(0)
            salt.fill(0)
        }
    }

    fun unwrapVaultKey(pin: String, wrapped: WrappedVaultKey): ByteArray {
        require(wrapped.iterations in MIN_ACCEPTED_ITERATIONS..MAX_ACCEPTED_ITERATIONS) {
            "Paramètres de dérivation invalides"
        }
        val salt = decode(wrapped.saltBase64)
        require(salt.size == SALT_BYTES) { "Sel invalide" }
        val kek = deriveKey(pin, salt, wrapped.iterations)
        return try {
            decryptBytes(
                key = kek,
                encoded = decode(wrapped.ciphertextBase64),
                aad = wrapAad(wrapped.saltBase64, wrapped.iterations),
            ).also { vaultKey ->
                require(vaultKey.size == VAULT_KEY_BYTES) { "Clé de coffre invalide" }
            }
        } finally {
            kek.fill(0)
            salt.fill(0)
        }
    }

    fun encryptVault(vaultKey: ByteArray, plaintext: String): String {
        require(vaultKey.size == VAULT_KEY_BYTES) { "Clé de coffre invalide" }
        return encode(encryptBytes(vaultKey, plaintext.toByteArray(Charsets.UTF_8), VAULT_AAD))
    }

    fun decryptVault(vaultKey: ByteArray, ciphertextBase64: String): String {
        require(vaultKey.size == VAULT_KEY_BYTES) { "Clé de coffre invalide" }
        return String(decryptBytes(vaultKey, decode(ciphertextBase64), VAULT_AAD), Charsets.UTF_8)
    }

    fun constantTimeEquals(first: ByteArray, second: ByteArray): Boolean =
        MessageDigest.isEqual(first, second)

    fun encode(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun decode(value: String): ByteArray = Base64.getDecoder().decode(value)

    private fun deriveKey(pin: String, salt: ByteArray, iterations: Int): ByteArray {
        val pinChars = pin.toCharArray()
        val spec = PBEKeySpec(pinChars, salt, iterations, VAULT_KEY_BYTES * 8)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .encoded
                ?: error("Dérivation de clé impossible")
        } finally {
            spec.clearPassword()
            pinChars.fill('\u0000')
        }
    }

    private fun encryptBytes(key: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        cipher.updateAAD(aad)
        val iv = cipher.iv
        require(iv.size == GCM_IV_BYTES) { "IV AES-GCM inattendu" }
        return iv + cipher.doFinal(plaintext)
    }

    private fun decryptBytes(key: ByteArray, encoded: ByteArray, aad: ByteArray): ByteArray {
        require(encoded.size > GCM_IV_BYTES) { "Données chiffrées tronquées" }
        val iv = encoded.copyOfRange(0, GCM_IV_BYTES)
        val ciphertext = encoded.copyOfRange(GCM_IV_BYTES, encoded.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    private fun wrapAad(saltBase64: String, iterations: Int): ByteArray =
        "LeafLock wrapped vault key v2|$iterations|$saltBase64".toByteArray(Charsets.UTF_8)
}
