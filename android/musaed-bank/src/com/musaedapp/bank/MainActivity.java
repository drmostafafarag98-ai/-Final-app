package com.musaedapp.bank;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import org.json.JSONObject;

/** One screen: connect to Musaed, choose the bank's sender name, allow SMS, send a test. */
public class MainActivity extends Activity {
    private static final int TEAL = Color.rgb(31, 92, 86), INK = Color.rgb(28, 42, 40), MUTED = Color.rgb(86, 101, 98), BG = Color.rgb(246, 244, 238);
    private TextView connState, smsState, status, seen;
    private EditText codeIn, sendersIn;
    private final Handler ui = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle s) {
        super.onCreate(s);
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(BG);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        int p = dp(20);
        col.setPadding(p, dp(28), p, dp(40));
        sv.addView(col);

        TextView title = text("Musaed Bank", 26, TEAL, true);
        col.addView(title);
        col.addView(text("بيبعت رسايل البنك بس لمُسَاعِد، عشان المصاريف تتسجّل. مش بيقرا أي رسايل تانية.", 15, MUTED, false));

        col.addView(section("١) اربط بمُسَاعِد"));
        col.addView(text("في مُسَاعِد: Stats ← Expenses ← From the bank ← Connect a phone. انسخ الكود والصقه هنا.", 14, MUTED, false));
        codeIn = new EditText(this);
        codeIn.setHint("الصق الكود هنا");
        codeIn.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        codeIn.setSingleLine(true);
        col.addView(codeIn, full());
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button paste = button("لصق", false);
        paste.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            ClipData cd = cm != null ? cm.getPrimaryClip() : null;
            if (cd != null && cd.getItemCount() > 0 && cd.getItemAt(0).getText() != null) codeIn.setText(cd.getItemAt(0).getText());
        }});
        Button save = button("ربط", true);
        save.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            String u = Store.saveCode(MainActivity.this, codeIn.getText().toString());
            if (u == null) { connState.setText("الكود ده مش صح. انسخه تاني من مُسَاعِد."); connState.setTextColor(Color.rgb(179, 38, 30)); return; }
            codeIn.setText("");
            refresh();
            sendTest();
        }});
        row.addView(paste, weight());
        row.addView(save, weight());
        col.addView(row, full());
        connState = text("", 14, MUTED, false);
        col.addView(connState);

        col.addView(section("٢) اسم البنك في الرسايل"));
        col.addView(text("اكتب اسم المرسل اللي بيظهر فوق رسالة البنك بالظبط (زي NBE). لو أكتر من اسم، افصل بينهم بفاصلة.", 14, MUTED, false));
        sendersIn = new EditText(this);
        sendersIn.setHint("مثلاً: NBE");
        sendersIn.setSingleLine(true);
        sendersIn.setText(Store.prefs(this).getString("senders", ""));
        col.addView(sendersIn, full());
        Button saveS = button("حفظ اسم البنك", true);
        saveS.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            Store.prefs(MainActivity.this).edit().putString("senders", sendersIn.getText().toString().trim()).apply();
            refresh();
            status.setText("اتحفظ ✓");
        }});
        col.addView(saveS, full());
        seen = text("", 13, MUTED, false);
        col.addView(seen);

        col.addView(section("٣) اسمح بقراية الرسايل"));
        smsState = text("", 14, MUTED, false);
        col.addView(smsState);
        Button allow = button("اسمح", true);
        allow.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            requestPermissions(new String[]{Manifest.permission.RECEIVE_SMS}, 1);
        }});
        col.addView(allow, full());
        col.addView(text("لو الزرار مش بيظهر الإذن: افتح إعدادات الأبلكيشن (App info) ← ⋮ فوق ← Allow restricted settings، وبعدين ارجع دوس \"اسمح\" تاني.", 13, MUTED, false));

        col.addView(section("الحالة"));
        status = text("", 14, INK, false);
        col.addView(status);
        Button test = button("ابعت تجربة لمُسَاعِد", false);
        test.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { sendTest(); } });
        col.addView(test, full());

        setContentView(sv);
        refresh();
        new Thread(new Runnable() { public void run() { final String r = Store.flush(MainActivity.this); ui.post(new Runnable() { public void run() { refresh(); } }); } }).start();
    }

    @Override public void onRequestPermissionsResult(int rc, String[] perms, int[] res) { refresh(); }
    @Override protected void onResume() { super.onResume(); refresh(); }

    private void sendTest() {
        status.setText("بيجرب…");
        new Thread(new Runnable() { public void run() {
            String msg;
            String url = Store.prefs(MainActivity.this).getString("url", null), key = Store.prefs(MainActivity.this).getString("key", null);
            if (url == null) msg = "اربط بمُسَاعِد الأول.";
            else {
                try {
                    JSONObject o = new JSONObject(); o.put("test", true);
                    int code = Store.post(url + "/api/bank-sms/in", key, o.toString());
                    msg = code == 200 ? "وصلت لمُسَاعِد ✓ (هيظهر \"Phone connected\" هناك)" : (code == 401 ? "الكود مش شغال. اعمل كود جديد من مُسَاعِد." : "السيرفر رد بـ " + code);
                } catch (Exception e) { msg = "مفيش إنترنت أو السيرفر مش بيرد."; }
            }
            final String m = msg;
            ui.post(new Runnable() { public void run() { status.setText(m); } });
        }}).start();
    }

    private void refresh() {
        String url = Store.prefs(this).getString("url", null);
        connState.setTextColor(url != null ? TEAL : MUTED);
        connState.setText(url != null ? "مربوط بـ " + url.replace("https://", "") + " ✓" : "لسه مش مربوط.");
        boolean ok = checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED;
        smsState.setText(ok ? "مسموح ✓" : "لسه مش مسموح.");
        smsState.setTextColor(ok ? TEAL : Color.rgb(179, 38, 30));
        String sn = Store.prefs(this).getString("seen", "");
        seen.setText(sn.isEmpty() ? "" : "آخر مرسلين وصلت منهم رسايل: " + sn.replace("\n", "، "));
        String st = Store.prefs(this).getString("status", "");
        if (status.getText().length() == 0) status.setText(st.isEmpty() ? "مستني أول رسالة من البنك." : st);
    }

    private TextView text(String t, int sp, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(t); v.setTextSize(sp); v.setTextColor(color);
        if (bold) v.setTypeface(Typeface.DEFAULT_BOLD);
        v.setPadding(0, dp(4), 0, dp(4));
        v.setLineSpacing(0, 1.15f);
        return v;
    }
    private TextView section(String t) { TextView v = text(t, 18, INK, true); v.setPadding(0, dp(22), 0, dp(4)); return v; }
    private Button button(String t, boolean primary) {
        Button b = new Button(this);
        b.setText(t); b.setAllCaps(false); b.setTextSize(16);
        b.setTextColor(primary ? Color.WHITE : TEAL);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(14)); g.setColor(primary ? TEAL : Color.WHITE); g.setStroke(dp(1), primary ? TEAL : Color.rgb(225, 221, 209));
        b.setBackground(g);
        b.setMinHeight(dp(50));
        return b;
    }
    private LinearLayout.LayoutParams full() { LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT); lp.topMargin = dp(8); return lp; }
    private LinearLayout.LayoutParams weight() { LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f); lp.setMargins(dp(4), 0, dp(4), 0); return lp; }
    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }
}
