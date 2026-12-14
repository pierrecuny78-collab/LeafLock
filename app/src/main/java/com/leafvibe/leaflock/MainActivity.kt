package com.leafvibe.leaflock

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val accent = Color(0xFF22C55E)
private val background = Color(0xFF0F1B2B)
private val surface = Color(0xFF192A3D)
private const val AUTO_LOCK_MILLIS = 5L * 60L * 1_000L
private const val REVEAL_MILLIS = 15_000L
private const val CLIPBOARD_CLEAR_MILLIS = 30_000L

class MainActivity : ComponentActivity() {
    private var lockSignal by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Bloque captures d'écran, enregistrement et aperçu dans les récents.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val store = VaultStore(this)
        setContent {
            LeafLockApp(store = store, lockSignal = lockSignal)
        }
    }

    override fun onPause() {
        super.onPause()
        // Dès que l'application n'est plus au premier plan, le coffre se
        // referme. La rotation recrée l'activité et repart verrouillée.
        if (!isChangingConfigurations) {
            lockSignal++
        }
    }
}

@Composable
private fun LeafLockApp(store: VaultStore, lockSignal: Int) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var status by remember { mutableStateOf(store.status()) }
    var unlocked by remember { mutableStateOf(false) }
    var vaultKey by remember { mutableStateOf<ByteArray?>(null) }
    val records = remember { mutableStateListOf<VaultEntry>() }

    var pinInput by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var pinError by remember { mutableStateOf("") }
    var notice by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var lockoutRemainingMillis by remember {
        mutableLongStateOf(store.remainingLockoutMillis())
    }
    var lastInteractionMillis by remember { mutableLongStateOf(System.currentTimeMillis()) }

    var query by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var secretInputVisible by remember { mutableStateOf(false) }
    var category by remember { mutableStateOf("Personnel") }
    var subcategory by remember { mutableStateOf("Général") }
    var collection by remember { mutableStateOf("Mes éléments") }
    var revealedId by remember { mutableStateOf<Long?>(null) }
    var pendingDelete by remember { mutableStateOf<VaultEntry?>(null) }

    var currentPinForChange by remember { mutableStateOf("") }
    var newPin by remember { mutableStateOf("") }
    var confirmNewPin by remember { mutableStateOf("") }

    fun touch() {
        lastInteractionMillis = System.currentTimeMillis()
    }

    fun lock() {
        vaultKey?.fill(0)
        vaultKey = null
        records.clear()
        unlocked = false
        pinInput = ""
        confirmPin = ""
        pinError = ""
        query = ""
        name = ""
        secret = ""
        category = "Personnel"
        subcategory = "Général"
        collection = "Mes éléments"
        secretInputVisible = false
        revealedId = null
        pendingDelete = null
        currentPinForChange = ""
        newPin = ""
        confirmNewPin = ""
        status = store.status()
        lockoutRemainingMillis = store.remainingLockoutMillis()
    }

    LaunchedEffect(lockSignal) {
        if (lockSignal > 0 && unlocked) lock()
    }

    DisposableEffect(Unit) {
        onDispose {
            vaultKey?.fill(0)
            records.clear()
        }
    }

    LaunchedEffect(unlocked, lastInteractionMillis) {
        if (unlocked) {
            delay(AUTO_LOCK_MILLIS)
            lock()
        }
    }

    LaunchedEffect(revealedId) {
        if (revealedId != null) {
            delay(REVEAL_MILLIS)
            revealedId = null
        }
    }

    LaunchedEffect(lockoutRemainingMillis) {
        while (lockoutRemainingMillis > 0) {
            delay(1_000L)
            lockoutRemainingMillis = store.remainingLockoutMillis()
        }
    }

    fun applyUnlock(result: UnlockResult) {
        records.clear()
        records.addAll(result.entries)
        vaultKey = result.vaultKey
        unlocked = true
        pinInput = ""
        confirmPin = ""
        pinError = ""
        status = store.status()
        notice = listOfNotNull(
            if (result.migrated) {
                "Coffre migré : tout le contenu, métadonnées comprises, est maintenant " +
                    "chiffré et lié à ton code."
            } else {
                null
            },
            if (result.cleanupPending) {
                "L'ancien format n'a pas pu être complètement effacé ; " +
                    "nouvelle tentative au prochain déverrouillage."
            } else {
                null
            },
            if (result.recoveredFromBackup) {
                "Le dernier enregistrement était illisible : la copie de secours " +
                    "du coffre a été restaurée."
            } else {
                null
            },
            if (result.weakPin) {
                "Ton code actuel est court. Choisis-en un d'au moins " +
                    "${VaultStore.MIN_NEW_PIN_LENGTH} chiffres dans la section ci-dessous."
            } else {
                null
            },
        ).joinToString(" ")
        touch()
    }

    fun submitPin() {
        if (busy || lockoutRemainingMillis > 0) return
        val creating = status.state == VaultState.NEW ||
            (status.state == VaultState.LEGACY && !status.hasLegacyPin)
        if (creating) {
            when {
                !VaultStore.isAcceptableNewPin(pinInput) -> {
                    pinError = "Choisis au moins ${VaultStore.MIN_NEW_PIN_LENGTH} chiffres, sans suite évidente."
                    return
                }
                pinInput != confirmPin -> {
                    pinError = "Les deux codes ne correspondent pas."
                    return
                }
            }
        } else if (pinInput.isEmpty()) {
            pinError = "Entre ton code."
            return
        }

        val pin = pinInput
        val submittedLockSignal = lockSignal
        busy = true
        pinError = ""
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    if (status.state == VaultState.NEW) {
                        store.createVault(pin)
                    } else {
                        store.unlock(pin)
                    }
                }
                if (lockSignal != submittedLockSignal) {
                    // L'application est passée en arrière-plan pendant la
                    // dérivation : ne pas ouvrir le coffre au retour.
                    result.vaultKey.fill(0)
                    lock()
                } else {
                    applyUnlock(result)
                }
            } catch (error: WrongPinException) {
                val delayMillis = withContext(Dispatchers.IO) { store.recordFailedAttempt() }
                lockoutRemainingMillis = store.remainingLockoutMillis()
                pinError = if (delayMillis > 0) {
                    "Code incorrect. Réessaie dans ${delayMillis / 1_000} secondes."
                } else {
                    "Code incorrect."
                }
                pinInput = ""
            } catch (error: WeakPinException) {
                pinError = "Choisis au moins ${VaultStore.MIN_NEW_PIN_LENGTH} chiffres, sans suite évidente."
            } catch (error: LockoutException) {
                lockoutRemainingMillis = error.remainingMillis
                pinError = "Trop de codes incorrects. Réessaie plus tard."
            } catch (error: VaultCorruptException) {
                pinError = error.message ?: "Coffre illisible."
            } catch (error: Exception) {
                pinError = "Ouverture impossible : ${error.message ?: "erreur inconnue"}"
            } finally {
                busy = false
            }
        }
    }

    fun saveRecords(updated: List<VaultEntry>, afterSave: () -> Unit) {
        // Copie de la clé : un verrouillage pendant l'écriture efface la clé
        // d'origine sans corrompre l'enregistrement en cours.
        val key = vaultKey?.copyOf() ?: return
        if (busy) {
            key.fill(0)
            return
        }
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { store.save(updated, key) }
                if (unlocked) {
                    records.clear()
                    records.addAll(updated)
                    afterSave()
                    touch()
                }
            } catch (error: Exception) {
                notice = "Enregistrement impossible : ${error.message ?: "erreur inconnue"}"
            } finally {
                key.fill(0)
                busy = false
            }
        }
    }

    fun copySecret(entry: VaultEntry) {
        touch()
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("LeafLock", entry.secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        notice = "Copié. Le presse-papiers sera effacé dans 30 secondes si rien d'autre n'est copié."
        Handler(Looper.getMainLooper()).postDelayed(
            {
                val current = clipboard.primaryClip
                    ?.takeIf { it.itemCount > 0 }
                    ?.getItemAt(0)
                    ?.coerceToText(context)
                    ?.toString()
                if (current == entry.secret) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        clipboard.clearPrimaryClip()
                    } else {
                        clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            },
            CLIPBOARD_CLEAR_MILLIS,
        )
    }

    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = accent,
            background = background,
            surface = surface,
        ),
    ) {
        if (!unlocked) {
            val creating = status.state == VaultState.NEW ||
                (status.state == VaultState.LEGACY && !status.hasLegacyPin)
            Surface(Modifier.fillMaxSize(), color = background) {
            Column(
                Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.Center,
            ) {
                Text("LeafLock", style = MaterialTheme.typography.headlineMedium, color = Color.White)
                Text(
                    when {
                        status.state == VaultState.NEW -> "Crée ton code maître"
                        creating -> "Crée un code pour protéger tes données existantes"
                        status.state == VaultState.LEGACY ->
                            "Déverrouille ton coffre pour le migrer vers le nouveau chiffrement"
                        else -> "Déverrouille ton coffre"
                    },
                    color = accent,
                )
                Spacer(Modifier.height(16.dp))
                OutlinedTextField(
                    value = pinInput,
                    onValueChange = { pinInput = it.filter { ch -> ch in '0'..'9' }.take(12) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Code PIN") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    enabled = !busy,
                )
                if (creating) {
                    OutlinedTextField(
                        value = confirmPin,
                        onValueChange = { confirmPin = it.filter { ch -> ch in '0'..'9' }.take(12) },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Confirmer le code PIN") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        enabled = !busy,
                    )
                    Text(
                        "Au moins ${VaultStore.MIN_NEW_PIN_LENGTH} chiffres. Ce code sert " +
                            "réellement à déchiffrer le coffre.",
                        color = Color.LightGray,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (lockoutRemainingMillis > 0) {
                    Text(
                        "Trop de codes incorrects. Réessaie dans " +
                            "${(lockoutRemainingMillis + 999) / 1_000} secondes.",
                        color = Color(0xFFFF8A80),
                    )
                }
                if (pinError.isNotBlank()) {
                    Text(pinError, color = Color(0xFFFF8A80))
                }
                Button(
                    onClick = ::submitPin,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy && lockoutRemainingMillis == 0L &&
                        status.state != VaultState.CORRUPT,
                ) {
                    Text(if (creating) "Créer et protéger le coffre" else "Déverrouiller")
                }
                if (busy) {
                    CircularProgressIndicator(color = accent)
                    Text(
                        "Dérivation sécurisée du code en cours…",
                        color = Color.LightGray,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Text(
                    "Garde ce code en lieu sûr : il n'existe pas de récupération locale. " +
                        "Sans lui, le coffre ne peut pas être déchiffré.",
                    color = Color.LightGray,
                    style = MaterialTheme.typography.bodySmall,
                )
                if (status.state == VaultState.CORRUPT) {
                    Text(
                        "Le coffre semble incomplet ou endommagé. Aucune création " +
                            "par-dessus n'est proposée, pour ne pas écraser des " +
                            "données récupérables. Ne désinstalle pas l'application.",
                        color = Color(0xFFFF8A80),
                    )
                }
            }
            }
            return@MaterialTheme
        }

        Scaffold(containerColor = background) { padding ->
            LazyColumn(
                Modifier.fillMaxSize().padding(padding).padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                item {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column {
                            Text(
                                "LeafLock",
                                style = MaterialTheme.typography.headlineMedium,
                                color = Color.White,
                            )
                            Text("Coffre chiffré · stockage local", color = accent)
                        }
                        TextButton(onClick = ::lock) {
                            Text("Verrouiller", color = accent)
                        }
                    }
                }
                if (notice.isNotBlank()) {
                    item { Text(notice, color = Color(0xFFFFD54F)) }
                }
                item {
                    OutlinedTextField(
                        value = query,
                        onValueChange = {
                            query = it
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Rechercher par nom ou catégorie") },
                        singleLine = true,
                    )
                }
                item {
                    OutlinedTextField(
                        value = name,
                        onValueChange = {
                            name = it
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Nom du compte / élément") },
                        singleLine = true,
                    )
                }
                item {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = secret,
                            onValueChange = {
                                secret = it
                                touch()
                            },
                            modifier = Modifier.weight(1f),
                            label = { Text("Mot de passe / note secrète") },
                            visualTransformation = if (secretInputVisible) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        )
                        TextButton(
                            onClick = {
                                secretInputVisible = !secretInputVisible
                                touch()
                            },
                        ) {
                            Text(if (secretInputVisible) "Masquer" else "Afficher", color = accent)
                        }
                    }
                }
                item {
                    OutlinedTextField(
                        value = category,
                        onValueChange = {
                            category = it
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Catégorie") },
                        singleLine = true,
                    )
                }
                item {
                    OutlinedTextField(
                        value = subcategory,
                        onValueChange = {
                            subcategory = it
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Sous-catégorie") },
                        singleLine = true,
                    )
                }
                item {
                    OutlinedTextField(
                        value = collection,
                        onValueChange = {
                            collection = it
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Collection") },
                        singleLine = true,
                    )
                }
                item {
                    Button(
                        onClick = {
                            if (name.isNotBlank() && secret.isNotBlank()) {
                                val entry = VaultEntry(
                                    id = newEntryId(records),
                                    name = name.trim(),
                                    secret = secret,
                                    category = category.trim().ifBlank { "Personnel" },
                                    subcategory = subcategory.trim().ifBlank { "Général" },
                                    collection = collection.trim().ifBlank { "Mes éléments" },
                                )
                                saveRecords(listOf(entry) + records.toList()) {
                                    name = ""
                                    secret = ""
                                    secretInputVisible = false
                                    notice = "Élément enregistré dans le coffre chiffré."
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    ) {
                        Text("Enregistrer")
                    }
                }
                item {
                    Text(
                        "Éléments protégés",
                        color = accent,
                        style = MaterialTheme.typography.titleLarge,
                    )
                }
                items(
                    records.filter { entry ->
                        query.isBlank() ||
                            entry.name.contains(query, ignoreCase = true) ||
                            entry.category.contains(query, ignoreCase = true) ||
                            entry.subcategory.contains(query, ignoreCase = true) ||
                            entry.collection.contains(query, ignoreCase = true)
                    },
                    key = { it.id },
                ) { entry ->
                    Card(colors = CardDefaults.cardColors(containerColor = surface)) {
                        Column(Modifier.padding(14.dp)) {
                            Text(
                                entry.name,
                                color = Color.White,
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Text(
                                "${entry.category} › ${entry.subcategory} · ${entry.collection}",
                                color = accent,
                                style = MaterialTheme.typography.labelSmall,
                            )
                            Text(
                                if (revealedId == entry.id) entry.secret else "••••••••••••",
                                color = Color.LightGray,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(
                                    onClick = {
                                        revealedId = if (revealedId == entry.id) null else entry.id
                                        touch()
                                    },
                                ) {
                                    Text(
                                        if (revealedId == entry.id) "Masquer" else "Afficher",
                                        color = accent,
                                    )
                                }
                                TextButton(onClick = { copySecret(entry) }) {
                                    Text("Copier", color = accent)
                                }
                                TextButton(
                                    onClick = {
                                        pendingDelete = entry
                                        touch()
                                    },
                                ) {
                                    Text("Supprimer", color = accent)
                                }
                            }
                        }
                    }
                }
                item {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Changer le code maître",
                        color = accent,
                        style = MaterialTheme.typography.titleLarge,
                    )
                    Text(
                        "Le contenu n'a pas besoin d'être rechiffré : seule la clé du coffre " +
                            "est réemballée avec le nouveau code.",
                        color = Color.LightGray,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                item {
                    OutlinedTextField(
                        value = currentPinForChange,
                        onValueChange = {
                            currentPinForChange = it.filter { ch -> ch in '0'..'9' }.take(12)
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Code actuel") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        enabled = !busy,
                    )
                }
                item {
                    OutlinedTextField(
                        value = newPin,
                        onValueChange = {
                            newPin = it.filter { ch -> ch in '0'..'9' }.take(12)
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Nouveau code (6 chiffres minimum)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        enabled = !busy,
                    )
                }
                item {
                    OutlinedTextField(
                        value = confirmNewPin,
                        onValueChange = {
                            confirmNewPin = it.filter { ch -> ch in '0'..'9' }.take(12)
                            touch()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Confirmer le nouveau code") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        enabled = !busy,
                    )
                }
                item {
                    Button(
                        onClick = {
                            val key = vaultKey?.copyOf() ?: return@Button
                            when {
                                !VaultStore.isAcceptableNewPin(newPin) -> {
                                    key.fill(0)
                                    notice = "Choisis au moins ${VaultStore.MIN_NEW_PIN_LENGTH} chiffres, sans suite évidente."
                                }
                                newPin != confirmNewPin -> {
                                    key.fill(0)
                                    notice = "Les deux nouveaux codes ne correspondent pas."
                                }
                                else -> {
                                    busy = true
                                    scope.launch {
                                        try {
                                            withContext(Dispatchers.IO) {
                                                store.changePin(currentPinForChange, newPin, key)
                                            }
                                            currentPinForChange = ""
                                            newPin = ""
                                            confirmNewPin = ""
                                            notice = "Code maître changé."
                                            touch()
                                        } catch (error: WrongPinException) {
                                            val delayMillis = withContext(Dispatchers.IO) {
                                                store.recordFailedAttempt()
                                            }
                                            lockoutRemainingMillis = store.remainingLockoutMillis()
                                            notice = if (delayMillis > 0) {
                                                "Code actuel incorrect. Réessaie dans " +
                                                    "${delayMillis / 1_000} secondes."
                                            } else {
                                                "Code actuel incorrect."
                                            }
                                        } catch (error: LockoutException) {
                                            lockoutRemainingMillis = error.remainingMillis
                                            notice = "Trop de codes incorrects. Réessaie plus tard."
                                        } catch (error: Exception) {
                                            notice = "Changement impossible : " +
                                                (error.message ?: "erreur inconnue")
                                        } finally {
                                            key.fill(0)
                                            busy = false
                                        }
                                    }
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    ) {
                        Text("Changer le code")
                    }
                }
                item {
                    Text(
                        "Tout le coffre — secrets, noms, catégories et collections — est chiffré " +
                            "avec AES-256-GCM. La clé du coffre est liée à ton code et à cet " +
                            "appareil. Le coffre se referme en arrière-plan et après 5 minutes " +
                            "sans utilisation. Pense à une sauvegarde chiffrée avant tout " +
                            "changement d'appareil.",
                        color = Color.LightGray,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }

        pendingDelete?.let { entry ->
            AlertDialog(
                onDismissRequest = { pendingDelete = null },
                title = { Text("Supprimer cet élément ?") },
                text = { Text("« ${entry.name} » sera définitivement supprimé du coffre.") },
                confirmButton = {
                    TextButton(
                        onClick = {
                            pendingDelete = null
                            val updated = records.toMutableList().apply { remove(entry) }
                            saveRecords(updated) {
                                if (revealedId == entry.id) revealedId = null
                                notice = "Élément supprimé."
                            }
                        },
                    ) {
                        Text("Supprimer", color = Color(0xFFFF8A80))
                    }
                },
                dismissButton = {
                    TextButton(onClick = { pendingDelete = null }) {
                        Text("Annuler")
                    }
                },
            )
        }
    }
}

private fun newEntryId(existing: List<VaultEntry>): Long {
    val random = SecureRandom()
    var id: Long
    do {
        id = random.nextLong() and Long.MAX_VALUE
    } while (id == 0L || existing.any { it.id == id })
    return id
}
