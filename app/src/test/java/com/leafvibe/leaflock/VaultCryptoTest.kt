package com.leafvibe.leaflock

import javax.crypto.AEADBadTagException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class VaultCryptoTest {
    @Test
    fun correctPinUnwrapsVaultKeyAndDecryptsWholeVault() {
        val entries = listOf(
            VaultEntry(
                id = 42L,
                name = "Compte exemple",
                secret = "secret-de-test",
                category = "Personnel",
                subcategory = "Général",
                collection = "Mes éléments",
            ),
        )
        val vaultKey = VaultCrypto.createVaultKey()
        val wrapped = VaultCrypto.wrapVaultKey("123456", vaultKey)
        val ciphertext = VaultCrypto.encryptVault(vaultKey, VaultCodec.encode(entries))

        assertFalse(ciphertext.contains("Compte exemple"))
        assertFalse(ciphertext.contains("secret-de-test"))
        assertFalse(ciphertext.contains("Personnel"))

        val unwrapped = VaultCrypto.unwrapVaultKey("123456", wrapped)
        assertArrayEquals(vaultKey, unwrapped)
        assertEquals(entries, VaultCodec.decode(VaultCrypto.decryptVault(unwrapped, ciphertext)))
    }

    @Test
    fun wrongPinCannotUnwrapVaultKey() {
        val wrapped = VaultCrypto.wrapVaultKey("123456", VaultCrypto.createVaultKey())

        assertThrows(AEADBadTagException::class.java) {
            VaultCrypto.unwrapVaultKey("654321", wrapped)
        }
    }

    @Test
    fun changingPinRewrapsSameVaultKey() {
        val vaultKey = VaultCrypto.createVaultKey()
        val oldWrapped = VaultCrypto.wrapVaultKey("1234", vaultKey)
        val verifiedKey = VaultCrypto.unwrapVaultKey("1234", oldWrapped)
        val newWrapped = VaultCrypto.wrapVaultKey("987654", verifiedKey)

        assertThrows(AEADBadTagException::class.java) {
            VaultCrypto.unwrapVaultKey("1234", newWrapped)
        }
        assertArrayEquals(vaultKey, VaultCrypto.unwrapVaultKey("987654", newWrapped))
    }

    @Test
    fun tamperedVaultCiphertextIsRejected() {
        val vaultKey = VaultCrypto.createVaultKey()
        val ciphertext = VaultCrypto.encryptVault(vaultKey, VaultCodec.encode(emptyList()))
        val bytes = VaultCrypto.decode(ciphertext)
        bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 1).toByte()

        assertThrows(AEADBadTagException::class.java) {
            VaultCrypto.decryptVault(vaultKey, VaultCrypto.encode(bytes))
        }
    }

    @Test
    fun eachWrapUsesFreshSaltAndCiphertext() {
        val vaultKey = VaultCrypto.createVaultKey()
        val first = VaultCrypto.wrapVaultKey("123456", vaultKey)
        val second = VaultCrypto.wrapVaultKey("123456", vaultKey)

        assertFalse(first.saltBase64 == second.saltBase64)
        assertFalse(first.ciphertextBase64 == second.ciphertextBase64)
        assertEquals(VaultCrypto.PBKDF2_ITERATIONS, first.iterations)
    }

    @Test
    fun legacyRecordsAreDecodedWithoutDroppingEntries() {
        val legacy = """
            [
              {
                "id": 7,
                "name": "Ancien compte",
                "secret": "chiffre-ancien",
                "category": "Banque",
                "subcategory": "Courant",
                "collection": "Important"
              },
              {
                "id": 8,
                "name": "Sans classement",
                "secret": "autre-chiffre"
              }
            ]
        """.trimIndent()

        val entries = VaultCodec.decodeLegacy(legacy) { encrypted ->
            "déchiffré:$encrypted"
        }

        assertEquals(2, entries.size)
        assertEquals("déchiffré:chiffre-ancien", entries[0].secret)
        assertEquals("Banque", entries[0].category)
        assertEquals("Personnel", entries[1].category)
        assertEquals("Général", entries[1].subcategory)
        assertEquals("Mes éléments", entries[1].collection)
    }

    @Test
    fun legacyDuplicateIdsAreReassigned() {
        val legacy = """
            [
              {"id": 100, "name": "Un", "secret": "a"},
              {"id": 100, "name": "Deux", "secret": "b"},
              {"id": 0, "name": "Trois", "secret": "c"}
            ]
        """.trimIndent()

        val entries = VaultCodec.decodeLegacy(legacy) { it }

        assertEquals(3, entries.map { it.id }.toSet().size)
        assertEquals(listOf("Un", "Deux", "Trois"), entries.map { it.name })
    }

    @Test
    fun attemptDelayGrowsAndIsCapped() {
        assertEquals(0L, AttemptPolicy.delayMillis(4))
        assertEquals(30_000L, AttemptPolicy.delayMillis(5))
        assertEquals(60_000L, AttemptPolicy.delayMillis(6))
        assertEquals(120_000L, AttemptPolicy.delayMillis(7))
        assertEquals(30L * 60L * 1_000L, AttemptPolicy.delayMillis(100))
    }
}
