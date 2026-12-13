package com.leafvibe.leaflock
import android.os.Bundle
import android.content.ClipData
import android.content.Context
import android.content.ClipboardManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import androidx.compose.ui.text.input.PasswordVisualTransformation

private val accent=Color(0xFF22C55E)
private const val alias="leaflock_aes"
data class VaultEntry(val id:Long,val name:String,val secret:String,val category:String,val subcategory:String,val collection:String)
private fun pinHash(pin:String,salt:ByteArray):String{val spec=PBEKeySpec(pin.toCharArray(),salt,120000,256);return Base64.encodeToString(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded,Base64.NO_WRAP)}
class MainActivity:ComponentActivity(){
 override fun onCreate(savedInstanceState:Bundle?){super.onCreate(savedInstanceState)
  val prefs=getSharedPreferences("leaflock",MODE_PRIVATE)
  fun key():SecretKey {
   val ks=java.security.KeyStore.getInstance("AndroidKeyStore").apply{load(null)}
   (ks.getKey(alias,null) as? SecretKey)?.let{return it}
   val gen=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore")
   gen.init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setRandomizedEncryptionRequired(true).build())
   return gen.generateKey()
  }
  fun encrypt(s:String):String {val c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key());val iv=c.iv;val data=c.doFinal(s.toByteArray(Charsets.UTF_8));return Base64.encodeToString(iv+data,Base64.NO_WRAP)}
  fun decrypt(s:String):String {val all=Base64.decode(s,Base64.NO_WRAP);val iv=all.copyOfRange(0,12);val data=all.copyOfRange(12,all.size);val c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,iv));return String(c.doFinal(data),Charsets.UTF_8)}
  val raw=runCatching{JSONArray(prefs.getString("records","[]"))}.getOrElse{JSONArray()}
  val initial=(0 until raw.length()).mapNotNull{i->raw.optJSONObject(i)?.let{o->runCatching{VaultEntry(o.getLong("id"),o.getString("name"),decrypt(o.getString("secret")),o.optString("category","Personnel"),o.optString("subcategory","Général"),o.optString("collection","Mes éléments"))}.getOrNull()}}
  setContent{
   var unlocked by remember{mutableStateOf(false)};var pinInput by remember{mutableStateOf("")};var confirmPin by remember{mutableStateOf("")};var pinError by remember{mutableStateOf("")};val savedPinHash=prefs.getString("pin_hash",null);val savedPinSalt=prefs.getString("pin_salt",null)
   var query by remember{mutableStateOf("")};var name by remember{mutableStateOf("")};var secret by remember{mutableStateOf("")};var category by remember{mutableStateOf("Personnel")};var subcategory by remember{mutableStateOf("Général")};var collection by remember{mutableStateOf("Mes éléments")};var reveal by remember{mutableStateOf(false)};val context=LocalContext.current
   val records= remember{mutableStateListOf<VaultEntry>().apply{addAll(initial)}}
   fun save(){val a=JSONArray();records.forEach{a.put(JSONObject().put("id",it.id).put("name",it.name).put("secret",encrypt(it.secret)).put("category",it.category).put("subcategory",it.subcategory).put("collection",it.collection))};prefs.edit().putString("records",a.toString()).apply()}
   MaterialTheme(colorScheme=darkColorScheme(primary=accent,background=Color(0xFF0F1B2B),surface=Color(0xFF192A3D))){
    if(!unlocked){
     Column(Modifier.fillMaxSize().padding(24.dp),verticalArrangement=Arrangement.Center){
      Text("LeafLock",style=MaterialTheme.typography.headlineMedium,color=Color.White)
      Text(if(savedPinHash==null)"Crée ton code maître" else "Déverrouille ton coffre",color=accent)
      Spacer(Modifier.height(16.dp))
      OutlinedTextField(pinInput,{pinInput=it.filter{ch->ch.isDigit()}.take(12)},Modifier.fillMaxWidth(),label={Text("Code PIN")},singleLine=true,visualTransformation=PasswordVisualTransformation())
      if(savedPinHash==null)OutlinedTextField(confirmPin,{confirmPin=it.filter{ch->ch.isDigit()}.take(12)},Modifier.fillMaxWidth(),label={Text("Confirmer le code PIN")},singleLine=true,visualTransformation=PasswordVisualTransformation())
      if(pinError.isNotBlank())Text(pinError,color=Color(0xFFFF8A80))
      Button(onClick={
       if(savedPinHash==null){
        if(pinInput.length<4||pinInput!=confirmPin)pinError="Choisis au moins 4 chiffres et confirme le même code."
        else{val salt=ByteArray(16);SecureRandom().nextBytes(salt);prefs.edit().putString("pin_salt",Base64.encodeToString(salt,Base64.NO_WRAP)).putString("pin_hash",pinHash(pinInput,salt)).apply();unlocked=true}
       }else{
        val salt=runCatching{Base64.decode(savedPinSalt,Base64.NO_WRAP)}.getOrElse{ByteArray(0)}
        if(salt.isNotEmpty()&&pinHash(pinInput,salt)==savedPinHash)unlocked=true else pinError="Code incorrect."
       }
      },modifier=Modifier.fillMaxWidth()){Text(if(savedPinHash==null)"Créer le coffre" else "Déverrouiller")}
      Text("Garde ce code en lieu sûr : il n'existe pas de récupération locale.",color=Color.LightGray,style=MaterialTheme.typography.bodySmall)
     }
    }else{
    Scaffold(containerColor=Color(0xFF0F1B2B)){pad->LazyColumn(Modifier.fillMaxSize().padding(pad).padding(18.dp),verticalArrangement=Arrangement.spacedBy(12.dp)){
     item{Text("LeafLock",style=MaterialTheme.typography.headlineMedium,color=Color.White);Text("Coffre-fort chiffré · stockage local",color=accent)}
     item{OutlinedTextField(query,{query=it},Modifier.fillMaxWidth(),label={Text("Rechercher")},singleLine=true)}
     item{OutlinedTextField(name,{name=it},Modifier.fillMaxWidth(),label={Text(if("LeafLock"=="LeafLock")"Nom du compte / élément" else "Mot ou expression")})}
     item{OutlinedTextField(secret,{secret=it},Modifier.fillMaxWidth(),label={Text(if("LeafLock"=="LeafLock")"Mot de passe / note secrète" else "Définition / explication")})}
     item{OutlinedTextField(category,{category=it},Modifier.fillMaxWidth(),label={Text("Catégorie")},singleLine=true)}
     item{OutlinedTextField(subcategory,{subcategory=it},Modifier.fillMaxWidth(),label={Text("Sous-catégorie")},singleLine=true)}
     item{OutlinedTextField(collection,{collection=it},Modifier.fillMaxWidth(),label={Text("Collection")},singleLine=true)}
     item{Button(onClick={if(name.isNotBlank()&&secret.isNotBlank()){records.add(0,VaultEntry(System.currentTimeMillis(),name.trim(),secret,category.trim(),subcategory.trim(),collection.trim()));save();name="";secret=""}},modifier=Modifier.fillMaxWidth()){Text("Enregistrer")}}
     item{Text(if("LeafLock"=="LeafLock")"Éléments protégés" else "Mon dictionnaire",color=accent,style=MaterialTheme.typography.titleLarge)}
     items(records.filter{it.name.contains(query,true)||it.secret.contains(query,true)||it.category.contains(query,true)||it.subcategory.contains(query,true)||it.collection.contains(query,true)}){r->Card(colors=CardDefaults.cardColors(containerColor=Color(0xFF192A3D))){Column(Modifier.padding(14.dp)){
 Text(r.name,color=Color.White,style=MaterialTheme.typography.titleMedium)
 Text("${r.category} › ${r.subcategory} · ${r.collection}",color=accent,style=MaterialTheme.typography.labelSmall)
 Text(if(reveal)r.secret else "••••••••••••",color=Color.LightGray)
 Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
  TextButton(onClick={reveal=!reveal}){Text(if(reveal)"Masquer" else "Afficher",color=accent)}
  TextButton(onClick={(context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("LeafLock",r.secret))}){Text("Copier",color=accent)}
  TextButton(onClick={records.remove(r);save()}){Text("Supprimer",color=accent)}
 }
}}}
     item{Text(if("LeafLock"=="LeafLock")"Les données sont chiffrées avec AES-GCM et une clé Android Keystore propre à l'appareil. Sauvegarde/export chiffré à ajouter avant tout changement d'appareil." else "Ajoute tes définitions, expressions, exemples et classe-les. Le contenu est conservé sur cet appareil.",color=Color.LightGray,style=MaterialTheme.typography.bodySmall)}
    }}
    }
   }
  }
 }
}