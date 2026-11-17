# JNI: Go calls nothing back, but the native methods must keep their names.
-keep class org.ratlines.app.Core { native <methods>; }
