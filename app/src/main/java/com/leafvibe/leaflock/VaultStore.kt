package com.leafvibe.leaflock

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec

class WrongPinException : Exception("Code incorrect")
class WeakPinException : Exception("Code trop court ou trop évident")
class LockoutException(val remainingMillis: Long) : Exception("Trop de codes incorrects")
class VaultCorruptException(message: String, cause: Throwable? = null) : Exception(message, cause)

enum class VaultState { NEW, LEGACY, CURRENT, CORRUPT }

data class VaultStatus(
    val state: VaultState,
    val hasLegacyPin: Boolean,
)

data class UnlockResult(
    val entries: List<VaultEntry>,
    val vaultKey: ByteArray,
    val migrated: Boolean,
    val cleanupPending: Boolean,
    val weakPin: Boolean,
    val recoveredFromBackup: Boolean = false,
)

/**
 * Stockage local du coffre.
 *
 * Le contenu complet et la clé emballée par le PIN sont conservés dans les
 * préférences privées de l'application. La clé emballée par le PIN reçoit en
 * plus une couche Android KeyStore propre à l'appareil. Aucune donnée n'est
 * déchiffrée avant la vérification cryptographique du PIN.
 */
class VaultStore(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun status(): VaultStatus {
        val hasCurrentVault = prefs.getInt(KEY_FORMAT, 0) == VaultCrypto.FORMAT_VERSION &&
            prefs.contains(KEY_SALT) &&
            prefs.contains(KEY_ITERATIONS) &&
            prefs.contains(KEY_WRAPPED_KEY) &&
            prefs.contains(KEY_VAULT_CIPHERTEXT)
        if (hasCurrentVault) return VaultStatus(VaultState.CURRENT, hasLegacyPin = false)

        val hasPartialCurrentVault = prefs.contains(KEY_FORMAT) ||
            prefs.contains(KEY_SALT) ||
            prefs.contains(KEY_ITERATIONS) ||
            prefs.contains(KEY_WRAPPED_KEY) ||
            prefs.contains(KEY_VAULT_CIPHERTEXT) ||
            prefs.contains(KEY_VAULT_BACKUP)
        if (hasPartialCurrentVault) {
            // Ne jamais proposer de créer un nouveau coffre par-dessus des
            // restes potentiellement récupérables.
            return VaultStatus(VaultState.CORRUPT, hasLegacyPin = false)
        }

        val hasLegacyPin = prefs.contains(KEY_LEGACY_PIN_HASH)
        val hasLegacyRecords = prefs.getString(KEY_LEGACY_RECORDS, null)
            ?.let { it.isNotBlank() && it != "[]" }
            ?: false
        return if (hasLegacyPin || hasLegacyRecords) {
            VaultStatus(VaultState.LEGACY, hasLegacyPin)
        } else {
            VaultStatus(VaultState.NEW, hasLegacyPin = false)
        }
    }

    fun remainingLockoutMillis(nowMillis: Long = System.currentTimeMillis()): Long =
        (prefs.getLong(KEY_LOCKOUT_UNTIL, 0L) - nowMillis).coerceAtLeast(0L)

    fun recordFailedAttempt(nowMillis: Long = System.currentTimeMillis()): Long {
        val failedAttempts = prefs.getInt(KEY_FAILED_ATTEMPTS, 0) + 1
        val delay = AttemptPolicy.delayMillis(failedAttempts)
        prefs.edit()
            .putInt(KEY_FAILED_ATTEMPTS, failedAttempts)
            .putLong(KEY_LOCKOUT_UNTIL, if (delay > 0) nowMillis + delay else 0L)
            .commit()
        return delay
    }

    fun resetFailedAttempts() {
        prefs.edit()
            .remove(KEY_FAILED_ATTEMPTS)
            .remove(KEY_LOCKOUT_UNTIL)
            .commit()
    }

    @Synchronized
    fun createVault(pin: String): UnlockResult {
        if (!isAcceptableNewPin(pin)) throw WeakPinException()
        check(status().state == VaultState.NEW) { "Un coffre existe déjà" }
        val vaultKey = VaultCrypto.createVaultKey()
        val cleanupPending = persistVault(
            pin = pin,
            entries = emptyList(),
            vaultKey = vaultKey,
            removeLegacyAfterVerify = false,
        )
        resetFailedAttempts()
        return UnlockResult(
            entries = emptyList(),
            vaultKey = vaultKey,
            migrated = false,
            cleanupPending = cleanupPending,
            weakPin = false,
        )
    }

    @Synchronized
    fun unlock(pin: String): UnlockResult {
        val remaining = remainingLockoutMillis()
        if (remaining > 0) throw LockoutException(remaining)
        return when (status().state) {
            VaultState.CURRENT -> unlockCurrent(pin)
            VaultState.LEGACY -> unlockLegacyAndMigrate(pin)
            VaultState.NEW -> throw VaultCorruptException("Aucun coffre à déverrouiller")
            VaultState.CORRUPT -> throw VaultCorruptException(
                "Coffre incomplet ou endommagé : aucune création par-dessus n'est proposée",
            )
        }
    }

    @Synchronized
    fun save(entries: List<VaultEntry>, vaultKey: ByteArray) {
        val ciphertext = VaultCrypto.encryptVault(vaultKey, VaultCodec.encode(entries))
        // Vérifier le nouveau blob avant de remplacer l'ancien.
        val verified = VaultCodec.decode(VaultCrypto.decryptVault(vaultKey, ciphertext))
        if (verified != entries) {
            throw VaultCorruptException("Enregistrement du coffre non confirmé")
        }
        val previous = prefs.getString(KEY_VAULT_CIPHERTEXT, null)
        val editor = prefs.edit().putString(KEY_VAULT_CIPHERTEXT, ciphertext)
        if (previous != null) editor.putString(KEY_VAULT_BACKUP, previous)
        if (!editor.commit()) {
            throw VaultCorruptException("Enregistrement du coffre impossible")
        }
        removeLegacyDataIfPresent()
    }

    @Synchronized
    fun changePin(currentPin: String, newPin: String, vaultKey: ByteArray) {
        val remaining = remainingLockoutMillis()
        if (remaining > 0) throw LockoutException(remaining)
        if (!isAcceptableNewPin(newPin)) throw WeakPinException()

        val oldSalt = prefs.getString(KEY_SALT, null)
            ?: throw VaultCorruptException("Coffre incomplet")
        val oldIterations = prefs.getInt(KEY_ITERATIONS, 0)
        val oldWrapped = prefs.getString(KEY_WRAPPED_KEY, null)
            ?: throw VaultCorruptException("Coffre incomplet")

        val pinWrapped = try {
            deviceUnwrap(oldWrapped, oldSalt, oldIterations)
        } catch (error: Exception) {
            throw VaultCorruptException("Clé de l'appareil indisponible", error)
        }
        val verifiedKey = try {
            VaultCrypto.unwrapVaultKey(
                currentPin,
                VaultCrypto.WrappedVaultKey(
                    saltBase64 = oldSalt,
                    iterations = oldIterations,
                    ciphertextBase64 = pinWrapped,
                ),
            )
        } catch (error: AEADBadTagException) {
            throw WrongPinException()
        }
        val matches = VaultCrypto.constantTimeEquals(verifiedKey, vaultKey)
        verifiedKey.fill(0)
        if (!matches) throw WrongPinException()

        val wrapped = VaultCrypto.wrapVaultKey(newPin, vaultKey)
        val deviceWrapped = deviceWrap(wrapped.ciphertextBase64, wrapped.saltBase64, wrapped.iterations)
        val saved = prefs.edit()
            .putString(KEY_SALT, wrapped.saltBase64)
            .putInt(KEY_ITERATIONS, wrapped.iterations)
            .putString(KEY_WRAPPED_KEY, deviceWrapped)
            .commit()
        if (!saved) throw VaultCorruptException("Changement de code impossible")

        val verified = runCatching {
            val readBackKey = VaultCrypto.unwrapVaultKey(
                newPin,
                VaultCrypto.WrappedVaultKey(
                    saltBase64 = prefs.getString(KEY_SALT, null) ?: error("Sel absent"),
                    iterations = prefs.getInt(KEY_ITERATIONS, 0),
                    ciphertextBase64 = deviceUnwrap(
                        prefs.getString(KEY_WRAPPED_KEY, null) ?: error("Clé absente"),
                        prefs.getString(KEY_SALT, null) ?: error("Sel absent"),
                        prefs.getInt(KEY_ITERATIONS, 0),
                    ),
                ),
            )
            val ok = VaultCrypto.constantTimeEquals(readBackKey, vaultKey)
            readBackKey.fill(0)
            ok
        }.getOrDefault(false)

        if (!verified) {
            val restored = prefs.edit()
                .putString(KEY_SALT, oldSalt)
                .putInt(KEY_ITERATIONS, oldIterations)
                .putString(KEY_WRAPPED_KEY, oldWrapped)
                .commit()
            throw VaultCorruptException(
                if (restored) {
                    "Changement de code non confirmé, ancien code restauré"
                } else {
                    "Changement de code non confirmé et restauration impossible"
                },
            )
        }
        resetFailedAttempts()
    }

    private fun unlockCurrent(pin: String): UnlockResult {
        val salt = prefs.getString(KEY_SALT, null)
            ?: throw VaultCorruptException("Coffre incomplet")
        val iterations = prefs.getInt(KEY_ITERATIONS, 0)
        val deviceWrapped = prefs.getString(KEY_WRAPPED_KEY, null)
            ?: throw VaultCorruptException("Coffre incomplet")
        val vaultCiphertext = prefs.getString(KEY_VAULT_CIPHERTEXT, null)
            ?: throw VaultCorruptException("Coffre incomplet")

        val pinWrapped = try {
            deviceUnwrap(deviceWrapped, salt, iterations)
        } catch (error: Exception) {
            throw VaultCorruptException("Clé de l'appareil indisponible", error)
        }

        val vaultKey = try {
            VaultCrypto.unwrapVaultKey(
                pin,
                VaultCrypto.WrappedVaultKey(salt, iterations, pinWrapped),
            )
        } catch (error: AEADBadTagException) {
            throw WrongPinException()
        } catch (error: IllegalArgumentException) {
            throw VaultCorruptException("Paramètres du coffre endommagés", error)
        }

        var recoveredFromBackup = false
        val entries = try {
            VaultCodec.decode(VaultCrypto.decryptVault(vaultKey, vaultCiphertext))
        } catch (mainError: Exception) {
            val backup = prefs.getString(KEY_VAULT_BACKUP, null)
            val recovered = backup?.let {
                runCatching {
                    VaultCodec.decode(VaultCrypto.decryptVault(vaultKey, it))
                }.getOrNull()
            }
            if (recovered == null) {
                vaultKey.fill(0)
                throw VaultCorruptException("Contenu du coffre illisible", mainError)
            }
            // Restaurer le dernier blob valide comme blob principal.
            prefs.edit().putString(KEY_VAULT_CIPHERTEXT, checkNotNull(backup)).commit()
            recoveredFromBackup = true
            recovered
        }

        val cleanupPending = removeLegacyDataIfPresent()
        resetFailedAttempts()
        return UnlockResult(
            entries = entries,
            vaultKey = vaultKey,
            migrated = false,
            cleanupPending = cleanupPending,
            weakPin = pin.length < MIN_NEW_PIN_LENGTH,
            recoveredFromBackup = recoveredFromBackup,
        )
    }

    private fun unlockLegacyAndMigrate(pin: String): UnlockResult {
        val legacyHash = prefs.getString(KEY_LEGACY_PIN_HASH, null)
        val legacySalt = prefs.getString(KEY_LEGACY_PIN_SALT, null)

        if (legacyHash != null) {
            if (legacySalt == null) {
                throw VaultCorruptException("Ancien code maître incomplet")
            }
            if (!verifyLegacyPin(pin, legacySalt, legacyHash)) {
                throw WrongPinException()
            }
        } else if (!isAcceptableNewPin(pin)) {
            // Données anciennes sans PIN enregistré : on exige directement un
            // nouveau code d'au moins 6 chiffres avant migration.
            throw WeakPinException()
        }

        val recordsJson = prefs.getString(KEY_LEGACY_RECORDS, "[]") ?: "[]"
        val entries = try {
            VaultCodec.decodeLegacy(recordsJson) { encryptedSecret ->
                legacyDecrypt(encryptedSecret)
            }
        } catch (error: Exception) {
            // Ne rien écraser si une seule entrée est illisible.
            throw VaultCorruptException(
                "Migration interrompue : une ancienne entrée est illisible, données d'origine conservées",
                error,
            )
        }

        val vaultKey = VaultCrypto.createVaultKey()
        val cleanupPending = try {
            persistVault(
                pin = pin,
                entries = entries,
                vaultKey = vaultKey,
                removeLegacyAfterVerify = true,
            )
        } catch (error: Exception) {
            vaultKey.fill(0)
            throw error
        }
        resetFailedAttempts()
        return UnlockResult(
            entries = entries,
            vaultKey = vaultKey,
            migrated = true,
            cleanupPending = cleanupPending,
            weakPin = pin.length < MIN_NEW_PIN_LENGTH,
        )
    }

    /**
     * Écrit le nouveau format, le relit et le déchiffre pour vérification,
     * puis seulement supprime l'ancien format. Retourne true si l'ancien
     * format n'a pas pu être effacé et devra l'être au prochain déverrouillage.
     */
    private fun persistVault(
        pin: String,
        entries: List<VaultEntry>,
        vaultKey: ByteArray,
        removeLegacyAfterVerify: Boolean,
    ): Boolean {
        val wrapped = VaultCrypto.wrapVaultKey(pin, vaultKey)
        val deviceWrapped = deviceWrap(wrapped.ciphertextBase64, wrapped.saltBase64, wrapped.iterations)
        val vaultCiphertext = VaultCrypto.encryptVault(vaultKey, VaultCodec.encode(entries))

        val saved = prefs.edit()
            .putInt(KEY_FORMAT, VaultCrypto.FORMAT_VERSION)
            .putString(KEY_SALT, wrapped.saltBase64)
            .putInt(KEY_ITERATIONS, wrapped.iterations)
            .putString(KEY_WRAPPED_KEY, deviceWrapped)
            .putString(KEY_VAULT_CIPHERTEXT, vaultCiphertext)
            .commit()
        if (!saved) throw VaultCorruptException("Écriture du nouveau coffre impossible")

        val verifiedEntries = try {
            val readBackKey = VaultCrypto.unwrapVaultKey(
                pin,
                VaultCrypto.WrappedVaultKey(
                    saltBase64 = prefs.getString(KEY_SALT, null) ?: error("Sel absent"),
                    iterations = prefs.getInt(KEY_ITERATIONS, 0),
                    ciphertextBase64 = deviceUnwrap(
                        prefs.getString(KEY_WRAPPED_KEY, null) ?: error("Clé absente"),
                        prefs.getString(KEY_SALT, null) ?: error("Sel absent"),
                        prefs.getInt(KEY_ITERATIONS, 0),
                    ),
                ),
            )
            try {
                val decoded = VaultCodec.decode(
                    VaultCrypto.decryptVault(
                        readBackKey,
                        prefs.getString(KEY_VAULT_CIPHERTEXT, null)
                            ?: error("Contenu absent"),
                    ),
                )
                if (!VaultCrypto.constantTimeEquals(readBackKey, vaultKey)) {
                    error("Clé relue différente")
                }
                decoded
            } finally {
                readBackKey.fill(0)
            }
        } catch (error: Exception) {
            // Retirer le format v2 non confirmé pour que l'ancien format
            // reste accessible et que la migration puisse être retentée.
            removeCurrentVaultKeys()
            throw VaultCorruptException(
                "Nouveau coffre non confirmé ; ancien format conservé",
                error,
            )
        }
        if (verifiedEntries != entries) {
            removeCurrentVaultKeys()
            throw VaultCorruptException(
                "Nouveau coffre non confirmé ; ancien format conservé",
            )
        }

        return if (removeLegacyAfterVerify) removeLegacyDataIfPresent() else false
    }

    private fun removeCurrentVaultKeys() {
        prefs.edit()
            .remove(KEY_FORMAT)
            .remove(KEY_SALT)
            .remove(KEY_ITERATIONS)
            .remove(KEY_WRAPPED_KEY)
            .remove(KEY_VAULT_CIPHERTEXT)
            .remove(KEY_VAULT_BACKUP)
            .commit()
    }

    private fun removeLegacyDataIfPresent(): Boolean {
        val hasLegacyPrefs = prefs.contains(KEY_LEGACY_RECORDS) ||
            prefs.contains(KEY_LEGACY_PIN_HASH) ||
            prefs.contains(KEY_LEGACY_PIN_SALT)
        if (hasLegacyPrefs) {
            val removed = prefs.edit()
                .remove(KEY_LEGACY_RECORDS)
                .remove(KEY_LEGACY_PIN_HASH)
                .remove(KEY_LEGACY_PIN_SALT)
                .commit()
            if (!removed) return true
        }
        // L'ancienne clé ne sert plus une fois les anciennes données effacées.
        return try {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (keyStore.containsAlias(LEGACY_KEY_ALIAS)) {
                keyStore.deleteEntry(LEGACY_KEY_ALIAS)
            }
            false
        } catch (error: Exception) {
            true
        }
    }

    private fun verifyLegacyPin(pin: String, saltBase64: String, expectedHashBase64: String): Boolean {
        val salt = try {
            Base64.decode(saltBase64, Base64.NO_WRAP)
        } catch (error: IllegalArgumentException) {
            throw VaultCorruptException("Ancien code maître endommagé", error)
        }
        val expected = try {
            Base64.decode(expectedHashBase64, Base64.NO_WRAP)
        } catch (error: IllegalArgumentException) {
            throw VaultCorruptException("Ancien code maître endommagé", error)
        }
        if (salt.size != 16 || expected.size != 32) {
            salt.fill(0)
            expected.fill(0)
            throw VaultCorruptException("Ancien code maître endommagé")
        }
        val pinChars = pin.toCharArray()
        val spec = PBEKeySpec(pinChars, salt, LEGACY_PBKDF2_ITERATIONS, 256)
        val actual = try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .encoded
                ?: throw VaultCorruptException("Vérification de l'ancien code impossible")
        } finally {
            spec.clearPassword()
            pinChars.fill('\u0000')
        }
        return try {
            MessageDigest.isEqual(actual, expected)
        } finally {
            actual.fill(0)
            expected.fill(0)
            salt.fill(0)
        }
    }

    private fun legacyDecrypt(encoded: String): String {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = keyStore.getKey(LEGACY_KEY_ALIAS, null) as? SecretKey
            ?: throw VaultCorruptException("Ancienne clé de l'appareil introuvable")
        val all = Base64.decode(encoded, Base64.NO_WRAP)
        require(all.size > GCM_IV_BYTES) { "Ancien secret tronqué" }
        val iv = all.copyOfRange(0, GCM_IV_BYTES)
        val ciphertext = all.copyOfRange(GCM_IV_BYTES, all.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }

    private fun deviceWrap(
        pinWrappedBase64: String,
        saltBase64: String,
        iterations: Int,
    ): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, deviceKey())
        cipher.updateAAD(deviceWrapAad(saltBase64, iterations))
        val encoded = cipher.iv + cipher.doFinal(VaultCrypto.decode(pinWrappedBase64))
        return VaultCrypto.encode(encoded)
    }

    private fun deviceUnwrap(
        deviceWrappedBase64: String,
        saltBase64: String,
        iterations: Int,
    ): String {
        val encoded = VaultCrypto.decode(deviceWrappedBase64)
        require(encoded.size > GCM_IV_BYTES) { "Clé emballée tronquée" }
        val iv = encoded.copyOfRange(0, GCM_IV_BYTES)
        val ciphertext = encoded.copyOfRange(GCM_IV_BYTES, encoded.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            deviceKey(),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        cipher.updateAAD(deviceWrapAad(saltBase64, iterations))
        return VaultCrypto.encode(cipher.doFinal(ciphertext))
    }

    private fun deviceWrapAad(saltBase64: String, iterations: Int): ByteArray =
        "LeafLock device wrap v2|$iterations|$saltBase64".toByteArray(Charsets.UTF_8)

    @Synchronized
    private fun deviceKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(DEVICE_KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val builder = KeyGenParameterSpec.Builder(
            DEVICE_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore",
        )
        generator.init(builder.build())
        return generator.generateKey()
    }

    companion object {
        const val MIN_NEW_PIN_LENGTH = 6

        fun isAcceptableNewPin(pin: String): Boolean {
            if (pin.length < MIN_NEW_PIN_LENGTH || pin.length > 12) return false
            if (!pin.all { it in '0'..'9' }) return false
            if (pin.toSet().size == 1) return false
            val ascending = pin.zipWithNext().all { (a, b) -> b - a == 1 }
            val descending = pin.zipWithNext().all { (a, b) -> a - b == 1 }
            return !ascending && !descending
        }

        private const val PREFS_NAME = "leaflock"
        private const val LEGACY_KEY_ALIAS = "leaflock_aes"
        private const val DEVICE_KEY_ALIAS = "leaflock_device_wrap_v2"
        private const val LEGACY_PBKDF2_ITERATIONS = 120_000
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128

        private const val KEY_FORMAT = "vault_format"
        private const val KEY_SALT = "vault_salt"
        private const val KEY_ITERATIONS = "vault_iterations"
        private const val KEY_WRAPPED_KEY = "wrapped_vault_key"
        private const val KEY_VAULT_CIPHERTEXT = "vault_ciphertext"
        private const val KEY_VAULT_BACKUP = "vault_ciphertext_backup"

        private const val KEY_LEGACY_RECORDS = "records"
        private const val KEY_LEGACY_PIN_HASH = "pin_hash"
        private const val KEY_LEGACY_PIN_SALT = "pin_salt"

        private const val KEY_FAILED_ATTEMPTS = "failed_attempts"
        private const val KEY_LOCKOUT_UNTIL = "lockout_until"
    }
}
