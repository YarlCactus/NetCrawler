package org.netcrawler.app

import android.content.Context
import com.chaquo.python.PyObject
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject

/** Accès au moteur Python NetCrawler (netcrawler.mobile.Bridge) embarqué par Chaquopy. À appeler hors du thread UI. */
class NetBridge(context: Context, demo: Boolean = false) {
    private val bridge: PyObject

    init {
        if (!Python.isStarted()) Python.start(AndroidPlatform(context.applicationContext))
        val mobile = Python.getInstance().getModule("netcrawler.mobile")
        bridge = mobile.callAttr("get_bridge", context.filesDir.absolutePath, demo)
    }

    private fun call(name: String, vararg args: Any?): JSONObject =
        JSONObject(bridge.callAttr(name, *args).toString())

    fun startScan(cidr: String = ""): JSONObject = call("start_scan", cidr)
    fun cancel(): JSONObject = call("cancel")
    fun state(since: Int): JSONObject = call("state", since)
    fun aiSettings(): JSONObject = call("ai_settings")
    fun setAiSettings(payload: JSONObject): JSONObject = call("set_ai_settings", payload.toString())
    fun runAi(force: Boolean = true): JSONObject = call("run_ai", force)
}
