# gomobile-generated JNI classes: keep every entry point reachable from JNI.
-keep class go.** { *; }
-keep class goclient.** { *; }

# protobuf (bundled inside the aar's go runtime is unaffected; this covers any java-side use)
-keep class com.google.protobuf.** { *; }
