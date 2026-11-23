package io.bizkit.voprf

import org.json.JSONArray
import org.json.JSONObject

internal fun String.hexToBytes(): ByteArray {
  require(length % 2 == 0) { "Odd hex length" }
  return ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

internal fun loadJson(name: String): JSONObject = JSONObject(loadText(name))

internal fun loadJsonArray(name: String): JSONArray = JSONArray(loadText(name))

private fun loadText(name: String): String {
  val stream = checkNotNull(object {}.javaClass.getResourceAsStream("/voprf/$name")) { "Missing fixture $name" }
  return stream.bufferedReader().use { it.readText() }
}

internal fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

internal fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }
