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

private val accent=Color(0xFF22C55E)
private const val alias="leaflock_aes"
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
  val initial=(0 until raw.length()).mapNotNull{i->raw.optJSONObject(i)?.let{o->runCatching{Triple(o.getLong("id"),o.getString("name"),decrypt(o.getString("secret")))}.getOrNull()}}
  setContent{
   var query by remember{mutableStateOf("")};var name by remember{mutableStateOf("")};var secret by remember{mutableStateOf("")};var category by remember{mutableStateOf("Personnel")};var collection by remember{mutableStateOf("Mes éléments")};var reveal by remember{mutableStateOf(false)};val context=LocalContext.current
   val records= remember{mutableStateListOf<Triple<Long,String,String>>().apply{addAll(initial)}}
   fun save(){val a=JSONArray();records.forEach{a.put(JSONObject().put("id",it.first).put("name",it.second).put("secret",encrypt(it.third)))};prefs.edit().putString("records",a.toString()).apply()}
   MaterialTheme(colorScheme=darkColorScheme(primary=accent,background=Color(0xFF0F1B2B),surface=Color(0xFF192A3D))){
    Scaffold(containerColor=Color(0xFF0F1B2B)){pad->LazyColumn(Modifier.fillMaxSize().padding(pad).padding(18.dp),verticalArrangement=Arrangement.spacedBy(12.dp)){
     item{Text("LeafLock",style=MaterialTheme.typography.headlineMedium,color=Color.White);Text("Coffre-fort chiffré · stockage local",color=accent)}
     item{OutlinedTextField(query,{query=it},Modifier.fillMaxWidth(),label={Text("Rechercher")},singleLine=true)}
     item{OutlinedTextField(name,{name=it},Modifier.fillMaxWidth(),label={Text(if("LeafLock"=="LeafLock")"Nom du compte / élément" else "Mot ou expression")})}
     item{OutlinedTextField(secret,{secret=it},Modifier.fillMaxWidth(),label={Text(if("LeafLock"=="LeafLock")"Mot de passe / note secrète" else "Définition / explication")})}
     item{OutlinedTextField(category,{category=it},Modifier.fillMaxWidth(),label={Text("Catégorie")},singleLine=true)}
     item{OutlinedTextField(collection,{collection=it},Modifier.fillMaxWidth(),label={Text("Collection")},singleLine=true)}
     item{Button(onClick={if(name.isNotBlank()&&secret.isNotBlank()){records.add(0,Triple(System.currentTimeMillis(),name.trim(),secret));save();name="";secret=""}},modifier=Modifier.fillMaxWidth()){Text("Enregistrer")}}
     item{Text(if("LeafLock"=="LeafLock")"Éléments protégés" else "Mon dictionnaire",color=accent,style=MaterialTheme.typography.titleLarge)}
     items(records.filter{it.second.contains(query,true)||it.third.contains(query,true)}){r->Card(colors=CardDefaults.cardColors(containerColor=Color(0xFF192A3D))){Column(Modifier.padding(14.dp)){
 Text(r.second,color=Color.White,style=MaterialTheme.typography.titleMedium)
 Text(if(reveal)r.third else "••••••••••••",color=Color.LightGray)
 Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
  TextButton(onClick={reveal=!reveal}){Text(if(reveal)"Masquer" else "Afficher",color=accent)}
  TextButton(onClick={(context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("LeafLock",r.third))}){Text("Copier",color=accent)}
  TextButton(onClick={records.remove(r);save()}){Text("Supprimer",color=accent)}
 }
}}}
     item{Text(if("LeafLock"=="LeafLock")"Les données sont chiffrées avec AES-GCM et une clé Android Keystore propre à l'appareil. Sauvegarde/export chiffré à ajouter avant tout changement d'appareil." else "Ajoute tes définitions, expressions, exemples et classe-les. Le contenu est conservé sur cet appareil.",color=Color.LightGray,style=MaterialTheme.typography.bodySmall)}
    }}
   }
  }
 }
}