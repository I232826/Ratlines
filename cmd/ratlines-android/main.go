//go:build android

// Command ratlines-android is the Ratlines engine (pkg/mobile) as a JNI
// library, libratlines.so, for the Android app. Build it with
// android/build-core.sh.
//
// Java side (org.ratlines.app.Core):
//
//	external fun init(dir: ByteArray): ByteArray
//	external fun call(request: ByteArray): ByteArray
//
// Requests and answers are JSON as UTF-8 bytes (not JNI strings, whose
// "modified UTF-8" can't carry emoji safely).
package main

/*
#include <jni.h>
#include <stdlib.h>

static jsize arrayLen(JNIEnv *env, jbyteArray a) {
	return a ? (*env)->GetArrayLength(env, a) : 0;
}
static void arrayCopy(JNIEnv *env, jbyteArray a, jsize n, void *buf) {
	(*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)buf);
}
static jbyteArray newArray(JNIEnv *env, const void *buf, jsize n) {
	jbyteArray a = (*env)->NewByteArray(env, n);
	if (a != NULL && n > 0) {
		(*env)->SetByteArrayRegion(env, a, 0, n, (const jbyte *)buf);
	}
	return a;
}
*/
import "C"

import (
	"encoding/json"
	"sync"
	_ "time/tzdata" // lending hours are in the owner's zone, also where the system has no zone files
	"unsafe"

	"github.com/I232826/ratlines/pkg/mobile"
)

var (
	mu     sync.Mutex
	engine *mobile.Engine
)

func goBytes(env *C.JNIEnv, a C.jbyteArray) []byte {
	n := C.arrayLen(env, a)
	if n == 0 {
		return nil
	}
	buf := make([]byte, int(n))
	C.arrayCopy(env, a, n, unsafe.Pointer(&buf[0]))
	return buf
}

func javaBytes(env *C.JNIEnv, b []byte) C.jbyteArray {
	if len(b) == 0 {
		return C.newArray(env, nil, 0)
	}
	return C.newArray(env, unsafe.Pointer(&b[0]), C.jsize(len(b)))
}

func errJSON(err error) []byte {
	b, _ := json.Marshal(mobile.Response{Error: err.Error()})
	return b
}

//export Java_org_ratlines_app_Core_init
func Java_org_ratlines_app_Core_init(env *C.JNIEnv, _ C.jclass, dir C.jbyteArray) C.jbyteArray {
	mu.Lock()
	defer mu.Unlock()
	if engine == nil {
		e, err := mobile.New(string(goBytes(env, dir)))
		if err != nil {
			return javaBytes(env, errJSON(err))
		}
		engine = e
	}
	return javaBytes(env, []byte(`{}`))
}

//export Java_org_ratlines_app_Core_call
func Java_org_ratlines_app_Core_call(env *C.JNIEnv, _ C.jclass, req C.jbyteArray) C.jbyteArray {
	mu.Lock()
	e := engine
	mu.Unlock()
	if e == nil {
		return javaBytes(env, []byte(`{"error":"not initialised"}`))
	}
	return javaBytes(env, e.Call(goBytes(env, req)))
}

func main() {}
