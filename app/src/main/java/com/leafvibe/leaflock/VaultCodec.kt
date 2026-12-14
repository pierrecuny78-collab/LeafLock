package com.leafvibe.leaflock

import org.json.JSONArray
import org.json.JSONObject

data class VaultEntry(
    val id: Long,
    val name: String,
    val secret: String,
    val category: String,
    val subcategory: String,
    val collection: String,
)

/**
 * Sérialisation du contenu du coffre. Le JSON produit ici est toujours chiffré
 * dans son intégralité avant stockage : noms, catégories et collections ne
 * restent donc plus en clair.
 */
object VaultCodec {
    fun encode(entries: List<VaultEntry>): String {
        val array = JSONArray()
        entries.forEach { entry ->
            array.put(
                JSONObject()
                    .put("id", entry.id)
                    .put("name", entry.name)
                    .put("secret", entry.secret)
                    .put("category", entry.category)
                    .put("subcategory", entry.subcategory)
                    .put("collection", entry.collection),
            )
        }
        return JSONObject()
            .put("version", VaultCrypto.FORMAT_VERSION)
            .put("entries", array)
            .toString()
    }

    fun decode(plaintext: String): List<VaultEntry> {
        val root = JSONObject(plaintext)
        require(root.getInt("version") == VaultCrypto.FORMAT_VERSION) {
            "Version de coffre non prise en charge"
        }
        val array = root.getJSONArray("entries")
        return List(array.length()) { index ->
            val item = array.getJSONObject(index)
            VaultEntry(
                id = item.getLong("id"),
                name = item.getString("name"),
                secret = item.getString("secret"),
                category = item.getString("category"),
                subcategory = item.getString("subcategory"),
                collection = item.getString("collection"),
            )
        }
    }

    /**
     * Lit l'ancien format uniquement après vérification du PIN. Toute entrée
     * illisible fait échouer la migration au lieu d'être silencieusement
     * supprimée : l'ancien stockage reste alors intact.
     */
    fun decodeLegacy(recordsJson: String, decryptSecret: (String) -> String): List<VaultEntry> {
        val array = JSONArray(recordsJson)
        val usedIds = mutableSetOf<Long>()
        var nextReplacementId = 1L
        return List(array.length()) { index ->
            val item = array.getJSONObject(index)
            var id = item.getLong("id")
            if (id == 0L || !usedIds.add(id)) {
                // L'ancien format utilisait l'heure en millisecondes comme ID :
                // des doublons sont possibles et casseraient la liste Compose.
                while (nextReplacementId in usedIds) nextReplacementId++
                id = nextReplacementId++
                usedIds.add(id)
            }
            VaultEntry(
                id = id,
                name = item.getString("name"),
                secret = decryptSecret(item.getString("secret")),
                category = item.optString("category", "Personnel"),
                subcategory = item.optString("subcategory", "Général"),
                collection = item.optString("collection", "Mes éléments"),
            )
        }
    }
}

/** Délai progressif après des PIN incorrects répétés. */
object AttemptPolicy {
    private const val FIRST_DELAY_MILLIS = 30_000L
    private const val MAX_DELAY_MILLIS = 30L * 60L * 1_000L

    fun delayMillis(failedAttempts: Int): Long {
        if (failedAttempts < 5) return 0L
        val exponent = (failedAttempts - 5).coerceAtMost(10)
        return (FIRST_DELAY_MILLIS shl exponent).coerceAtMost(MAX_DELAY_MILLIS)
    }
}
