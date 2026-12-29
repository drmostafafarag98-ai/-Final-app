# Musaed Bank (Android)

Tiny app for the phone that receives the clinic account's bank SMS. It forwards ONLY the SMS whose
sender matches the name typed in the app (e.g. NBE) to the clinic's server (`POST /api/bank-sms/in`,
header `X-Musaed-Key`). The owner reviews each payment in Musaed: Stats → Expenses → From the bank.

Built without Gradle (Ubuntu packages `android-sdk`, `android-sdk-platform-23`, `dalvik-exchange`):

```
SDK=/usr/lib/android-sdk/platforms/android-23/android.jar
aapt package -f -M AndroidManifest.xml -S res -I $SDK -F app.unaligned.apk
javac --release 8 -classpath $SDK -d obj src/com/musaedapp/bank/*.java
dalvik-exchange --dex --min-sdk-version=23 --output=classes.dex obj && aapt add app.unaligned.apk classes.dex
zipalign -f 4 app.unaligned.apk app.aligned.apk
apksigner sign --ks <keystore> --min-sdk-version 23 --out musaed-bank.apk app.aligned.apk
```

The signing key is not stored anywhere public. A build signed with a new key installs only after
uninstalling the old app (then paste the connection code again). Output goes to `/apps/musaed-bank.apk`.
