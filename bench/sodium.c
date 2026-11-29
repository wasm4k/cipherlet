// Benchmark-only Node addon. This is excluded from the runtime and Wasm builds.
// Bind the installed libsodium ABI; never rebuild or modify the reference library.
#include <node_api.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

typedef unsigned char byte;
typedef unsigned long long length;
typedef int (*stream64)(byte *,const byte *,length,const byte *,uint64_t,const byte *);
typedef int (*stream32)(byte *,const byte *,length,const byte *,uint32_t,const byte *);
typedef int (*seal)(byte *,length *,const byte *,length,const byte *,length,const byte *,const byte *,const byte *);
typedef int (*open_aead)(byte *,length *,byte *,const byte *,length,const byte *,length,const byte *,const byte *);
typedef int (*secretbox)(byte *,const byte *,length,const byte *,const byte *);
static stream32 chacha;
static stream64 streams[4];
static seal encryptors[2];
static open_aead decryptors[2];
static secretbox box, open_box;

static int bytes(napi_env env,napi_value value,byte **data,size_t *size) {
  napi_typedarray_type type; napi_value buffer; size_t offset;
  return napi_get_typedarray_info(env,value,&type,size,(void **)data,&buffer,&offset)==napi_ok && type==napi_uint8_array;
}

static napi_value run(napi_env env,napi_callback_info info) {
  napi_value args[7],result; size_t count=7; uint32_t algorithm,operation;
  byte *key,*nonce,*input,*output,*aad; size_t kn,nn,n,on,an;
  if(napi_get_cb_info(env,info,&count,args,NULL,NULL)!=napi_ok || count!=7 ||
     napi_get_value_uint32(env,args[0],&algorithm)!=napi_ok || algorithm>3 ||
     napi_get_value_uint32(env,args[1],&operation)!=napi_ok || operation>2 ||
     !bytes(env,args[2],&key,&kn) || kn!=32 || !bytes(env,args[3],&nonce,&nn) ||
     nn!=(algorithm==0?12:algorithm==2?8:24) || !bytes(env,args[4],&input,&n) ||
     !bytes(env,args[5],&output,&on) || !bytes(env,args[6],&aad,&an) ||
     (algorithm==2 && operation!=0) || (operation==2 && n<16) || n>0x7fffffffU) {
    napi_throw_type_error(env,NULL,"Invalid libsodium benchmark arguments"); return NULL;
  }
  length written=operation==1?n+16:operation==2?n-16:n;
  if(on<written) { napi_throw_range_error(env,NULL,"libsodium output capacity"); return NULL; }
  int status;
  if(operation==0) status=algorithm==0?chacha(output,input,n,nonce,0,key):streams[algorithm](output,input,n,nonce,0,key);
  else if(algorithm==3) status=(operation==1?box:open_box)(output,input,n,nonce,key);
  else if(operation==1) status=encryptors[algorithm](output,&written,input,n,aad,an,NULL,nonce,key);
  else status=decryptors[algorithm](output,&written,NULL,input,n,aad,an,nonce,key);
  if(status) { napi_throw_error(env,NULL,"libsodium operation failed"); return NULL; }
  napi_create_double(env,(double)written,&result); return result;
}

static napi_value initialize(napi_env env,napi_value exports) {
  const char *path=getenv("SODIUM_LIBRARY");
  if(!path) { napi_throw_error(env,NULL,"Set SODIUM_LIBRARY to the installed native library"); return NULL; }
  void *library=dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!library) { napi_throw_error(env,NULL,dlerror()); return NULL; }
  int (*init)(void); const char *(*version)(void);
#define LOAD(target,name) do { *(void **)(&(target))=dlsym(library,name); \
  if(!(target)) { napi_throw_error(env,NULL,"Missing libsodium symbol: " name); return NULL; } } while(0)
  LOAD(init,"sodium_init"); LOAD(version,"sodium_version_string");
  LOAD(chacha,"crypto_stream_chacha20_ietf_xor_ic");
  LOAD(streams[1],"crypto_stream_xchacha20_xor_ic");
  LOAD(streams[2],"crypto_stream_salsa20_xor_ic");
  LOAD(streams[3],"crypto_stream_xsalsa20_xor_ic");
  LOAD(encryptors[0],"crypto_aead_chacha20poly1305_ietf_encrypt");
  LOAD(decryptors[0],"crypto_aead_chacha20poly1305_ietf_decrypt");
  LOAD(encryptors[1],"crypto_aead_xchacha20poly1305_ietf_encrypt");
  LOAD(decryptors[1],"crypto_aead_xchacha20poly1305_ietf_decrypt");
  LOAD(box,"crypto_secretbox_easy"); LOAD(open_box,"crypto_secretbox_open_easy");
#undef LOAD
  if(init()<0) { napi_throw_error(env,NULL,"libsodium initialization failed"); return NULL; }
  napi_value fn,text;
  napi_create_function(env,"run",NAPI_AUTO_LENGTH,run,NULL,&fn); napi_set_named_property(env,exports,"run",fn);
  napi_create_string_utf8(env,version(),NAPI_AUTO_LENGTH,&text); napi_set_named_property(env,exports,"version",text);
  return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME,initialize)
