# Keep Passhkey JNI bridge classes and methods called by or calling into libpasshkey_mobile_lib.so.
-keep class dev.passhkey.plugin.KeystoreManager {
    public static byte[] sealMobileState(byte[]);
    public static byte[] discardInterruptedSplitKey(byte[]);
    public static byte[] unsealMobileState(byte[]);
    public static java.lang.String stateKeySecurityLevel();
    public static java.lang.String[] attestPairing(byte[]);
    native <methods>;
}

-keep class dev.passhkey.plugin.WakeBridge {
    public static boolean isRelayForeground();
    public static boolean isBleRunning();
    public static java.lang.String stateDir(android.content.Context);
    public static java.lang.String dispatchServiceCommand(android.content.Context, java.lang.String, java.lang.String);
    public static boolean awaitCertificate(android.content.Context, java.lang.String);
    public static void dispatchRelayAction(android.content.Context, java.lang.String);
    native <methods>;
}

-keep class dev.passhkey.plugin.SignApprovalActivity {
    native <methods>;
}

-keep class dev.passhkey.plugin.PasshkeyPlugin {
    native <methods>;
}
