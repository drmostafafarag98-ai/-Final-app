package com.musaedapp.bank;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Settings, the retry queue and the HTTPS call to the clinic's server. */
final class Store {
    private Store() {}
    static SharedPreferences prefs(Context c) { return c.getSharedPreferences("musaed_bank", Context.MODE_PRIVATE); }

    /** The code from Musaed is base64url of {"u": server url, "k": key}. Returns null if it is not valid. */
    static String saveCode(Context c, String code) {
        try {
            String t = code.trim().replace("\n", "").replace(" ", "");
            byte[] raw = Base64.decode(t, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            JSONObject o = new JSONObject(new String(raw, "UTF-8"));
            String u = o.getString("u").replaceAll("/+$", ""), k = o.getString("k");
            if (!u.startsWith("https://") || k.length() < 16) return null;
            prefs(c).edit().putString("url", u).putString("key", k).apply();
            return u;
        } catch (Exception e) { return null; }
    }

    static boolean senderMatches(Context c, String from) {
        String list = prefs(c).getString("senders", "");
        if (from == null || list.trim().isEmpty()) return false;
        String f = from.toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]", "");
        for (String s : list.split(",")) {
            String x = s.toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]", "");
            if (!x.isEmpty() && f.contains(x)) return true;
        }
        return false;
    }

    static synchronized void rememberSender(Context c, String from) {
        if (from == null || from.isEmpty()) return;
        String cur = prefs(c).getString("seen", "");
        StringBuilder out = new StringBuilder(from);
        int n = 1;
        for (String s : cur.split("\n")) {
            if (s.isEmpty() || s.equals(from) || n >= 8) continue;
            out.append("\n").append(s); n++;
        }
        prefs(c).edit().putString("seen", out.toString()).apply();
    }

    static synchronized void enqueue(Context c, String from, String body, long at) {
        try {
            JSONArray q = new JSONArray(prefs(c).getString("queue", "[]"));
            JSONObject o = new JSONObject();
            o.put("from", from); o.put("body", body); o.put("at", at);
            q.put(o);
            while (q.length() > 200) q.remove(0);
            prefs(c).edit().putString("queue", q.toString()).apply();
        } catch (Exception ignored) {}
    }

    /** Sends everything waiting. Returns a short status line. Call off the main thread. */
    static synchronized String flush(Context c) {
        String url = prefs(c).getString("url", null), key = prefs(c).getString("key", null);
        if (url == null || key == null) return "Not connected";
        JSONArray q;
        try { q = new JSONArray(prefs(c).getString("queue", "[]")); } catch (Exception e) { q = new JSONArray(); }
        int sent = 0;
        String err = null;
        while (q.length() > 0) {
            try {
                int code = post(url + "/api/bank-sms/in", key, q.getJSONObject(0).toString());
                if (code == 200) { q.remove(0); sent++; continue; }
                err = code == 401 ? "The code is no longer valid. Make a new one in Musaed." : "Server error " + code;
                if (code >= 400 && code < 500 && code != 401 && code != 429) { q.remove(0); continue; }
            } catch (Exception e) { err = "No internet. Will try again."; }
            break;
        }
        prefs(c).edit().putString("queue", q.toString()).apply();
        String now = new SimpleDateFormat("d MMM HH:mm", Locale.ENGLISH).format(new Date());
        String line = err != null ? now + " · " + err + (q.length() > 0 ? " (" + q.length() + " waiting)" : "")
                : now + " · " + (sent > 0 ? sent + " sent to Musaed" : "Nothing waiting");
        prefs(c).edit().putString("status", line).apply();
        return line;
    }

    static int post(String url, String key, String json) throws Exception {
        HttpURLConnection h = (HttpURLConnection) new URL(url).openConnection();
        h.setConnectTimeout(15000); h.setReadTimeout(20000);
        h.setRequestMethod("POST"); h.setDoOutput(true);
        h.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        h.setRequestProperty("X-Musaed-Key", key);
        OutputStream os = h.getOutputStream(); os.write(json.getBytes("UTF-8")); os.close();
        int code = h.getResponseCode();
        try { InputStream is = code < 400 ? h.getInputStream() : h.getErrorStream(); if (is != null) is.close(); } catch (Exception ignored) {}
        h.disconnect();
        return code;
    }
}
