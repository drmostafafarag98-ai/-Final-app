package com.musaedapp.bank;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.telephony.SmsMessage;
import java.util.LinkedHashMap;
import java.util.Map;

/** Gets every incoming SMS from Android; only the bank's (by sender name) is queued and sent. */
public class SmsReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        Bundle b = intent.getExtras();
        if (b == null) return;
        Object[] pdus = (Object[]) b.get("pdus");
        String format = b.getString("format");
        if (pdus == null) return;
        Map<String, StringBuilder> parts = new LinkedHashMap<>();
        long at = System.currentTimeMillis();
        for (Object p : pdus) {
            SmsMessage m = SmsMessage.createFromPdu((byte[]) p, format);
            if (m == null) continue;
            String from = m.getDisplayOriginatingAddress();
            if (from == null) from = "";
            at = m.getTimestampMillis() > 0 ? m.getTimestampMillis() : at;
            StringBuilder sb = parts.get(from);
            if (sb == null) { sb = new StringBuilder(); parts.put(from, sb); }
            sb.append(m.getDisplayMessageBody());
        }
        final Context app = context.getApplicationContext();
        boolean any = false;
        for (Map.Entry<String, StringBuilder> e : parts.entrySet()) {
            Store.rememberSender(app, e.getKey());
            if (Store.senderMatches(app, e.getKey())) { Store.enqueue(app, e.getKey(), e.getValue().toString(), at); any = true; }
        }
        if (!any) return;
        final PendingResult pr = goAsync();
        new Thread(new Runnable() {
            @Override public void run() {
                try { Store.flush(app); } finally { pr.finish(); }
            }
        }).start();
    }
}
