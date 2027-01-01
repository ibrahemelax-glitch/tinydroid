package tinydroid;

import android.hardware.security.keymint.*;
import android.os.*;
import android.system.keystore2.*;
import java.io.File;
import java.math.BigInteger;
import java.security.*;
import java.security.spec.*;
import java.util.ArrayList;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.Mac;
import javax.crypto.spec.*;

/**
 * The Keystore 2.0 daemon and the chip behind it. Keys are small files that belong to the app, Conscrypt does the
 * arithmetic. Everything apps see of it (the provider AndroidKeyStore, its key specs, KeyInfo, the exceptions)
 * is the framework's own code, which talks to this as it does to keystore2. There is no secure hardware, and
 * the keys say so; nothing vouches for them either, so attestation is refused as on a phone without it.
 */
public abstract class Keys extends IKeystoreService.Stub {
    private static final String SSL = "AndroidOpenSSL";
    private static boolean ordered;
    /** Called by the runtime before the list of security providers is made: with the two of the keystore, where a phone has them. */
    static Object providers() throws Exception {
        if (!ordered) {
            ordered = true;
            int n = 1;
            ArrayList<String> l = new ArrayList<>();
            for (String p; (p = Security.getProperty("security.provider." + n)) != null; n++) {
                if (p.endsWith(".BouncyCastleProvider")) l.add("android.security.keystore2.AndroidKeyStoreBCWorkaroundProvider");
                l.add(p);
            }
            l.add("android.security.keystore2.AndroidKeyStoreProvider");
            for (int i = 0; i < l.size(); i++) Security.setProperty("security.provider." + (i + 1), l.get(i));
        }
        java.lang.reflect.Method m = sun.security.jca.ProviderList.class.getDeclaredMethod("fromSecurityProperties");
        m.setAccessible(true);
        return Safe.first(m.invoke(null));
    }

    // ---- KeyParameter helpers ----
    private static KeyParameter kp(int tag, KeyParameterValue v) { KeyParameter p = new KeyParameter(); p.tag = tag; p.value = v; return p; }
    private static int intOf(KeyParameter p) {
        KeyParameterValue v = p.value;
        switch (v.getTag()) {
            case KeyParameterValue.algorithm: return v.getAlgorithm();
            case KeyParameterValue.blockMode: return v.getBlockMode();
            case KeyParameterValue.digest: return v.getDigest();
            case KeyParameterValue.ecCurve: return v.getEcCurve();
            case KeyParameterValue.hardwareAuthenticatorType: return v.getHardwareAuthenticatorType();
            case KeyParameterValue.integer: return v.getInteger();
            case KeyParameterValue.keyPurpose: return v.getKeyPurpose();
            case KeyParameterValue.origin: return v.getOrigin();
            case KeyParameterValue.paddingMode: return v.getPaddingMode();
            case KeyParameterValue.securityLevel: return v.getSecurityLevel();
            default: return 0;
        }
    }
    private static boolean has(KeyParameter[] a, int tag) { if (a != null) for (KeyParameter p : a) if (p.tag == tag) return true; return false; }
    private static ArrayList<Integer> ints(KeyParameter[] a, int tag) { ArrayList<Integer> r = new ArrayList<>(); if (a != null) for (KeyParameter p : a) if (p.tag == tag) r.add(intOf(p)); return r; }
    private static int one(KeyParameter[] a, int tag, int or) { ArrayList<Integer> l = ints(a, tag); return l.isEmpty() ? or : l.get(0); }
    private static boolean may(KeyParameter[] a, int tag, int v) { return ints(a, tag).contains(v); }
    private static long uint(KeyParameter[] a, int tag, long or) { if (a != null) for (KeyParameter p : a) if (p.tag == tag) return p.value.getInteger() & 0xffffffffL; return or; }
    private static long ulong(KeyParameter[] a, int tag, long or) { if (a != null) for (KeyParameter p : a) if (p.tag == tag) return p.value.getLongInteger(); return or; }
    private static long date(KeyParameter[] a, int tag) { if (a != null) for (KeyParameter p : a) if (p.tag == tag) return p.value.getDateTime(); return Long.MIN_VALUE; }
    private static byte[] bytes(KeyParameter[] a, int tag) { if (a != null) for (KeyParameter p : a) if (p.tag == tag) return p.value.getBlob(); return null; }
    private static boolean bool(KeyParameter[] a, int tag) { if (a != null) for (KeyParameter p : a) if (p.tag == tag && p.value.getBoolValue()) return true; return false; }
    private static KeyParameter[] copy(KeyParameter[] a) {
        if (a == null) return new KeyParameter[0];
        Parcel p = Parcel.obtain();
        try { p.writeTypedArray(a, 0); p.setDataPosition(0); KeyParameter[] r = p.createTypedArray(KeyParameter.CREATOR); return r == null ? new KeyParameter[0] : r; }
        finally { p.recycle(); }
    }
    private static KeyParameter[] with(KeyParameter[] a, KeyParameter... extra) {
        KeyParameter[] c = copy(a), r = Arrays.copyOf(c, c.length + extra.length);
        System.arraycopy(extra, 0, r, c.length, extra.length);
        return r;
    }
    private static KeyParameters wrap(KeyParameter... a) { KeyParameters k = new KeyParameters(); k.keyParameter = a; return k; }

    // ---- what is kept ----
    private static final class Key {
        long id, mtime;
        String name;
        KeyParameter[] may;
        byte[] raw, pub, cert, chain;
        Object secret, open;
        int alg() { return one(may, Tag.ALGORITHM, 0); }
        PrivateKey secret() throws GeneralSecurityException { if (secret == null) secret = KeyFactory.getInstance(alg() == Algorithm.RSA ? "RSA" : "EC", SSL).generatePrivate(new PKCS8EncodedKeySpec(raw)); return (PrivateKey) secret; }
        PublicKey open() throws GeneralSecurityException { if (open == null) open = KeyFactory.getInstance(alg() == Algorithm.RSA ? "RSA" : "EC", SSL).generatePublic(new X509EncodedKeySpec(pub)); return (PublicKey) open; }
    }
    /** The key that was used last: most apps have one. */
    private Key last;
    private static File dir() { return new File("/data/user_de/0/" + Pm.get().app.packageName, "keystore"); }
    private static byte[] sha256(String name) {
        try { return MessageDigest.getInstance("SHA-256", SSL).digest(name.getBytes("UTF-8")); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    private static long idOf(String name) {
        byte[] d = sha256(name);
        long v = 0;
        for (int i = 0; i < 8; i++) v = v << 8 | (d[i] & 0xffL);
        return v == 0 ? 1L : v;
    }
    /** Names are the app's business and may hold anything, so files are called by a digest of them. */
    private static File file(String name) {
        StringBuilder s = new StringBuilder();
        for (byte b : sha256(name)) if (s.length() < 40) s.append(Character.forDigit(b >> 4 & 15, 16)).append(Character.forDigit(b & 15, 16));
        return new File(dir(), s.toString());
    }
    private static Key read(File f) {
        Parcel p = Parcel.obtain();
        try {
            byte[] b = java.nio.file.Files.readAllBytes(f.toPath());
            p.unmarshall(b, 0, b.length); p.setDataPosition(0);
            if (p.readInt() != 2) return null;
            Key k = new Key();
            k.id = p.readLong(); k.mtime = p.readLong(); k.name = p.readString();
            k.raw = p.createByteArray(); k.pub = p.createByteArray(); k.cert = p.createByteArray(); k.chain = p.createByteArray();
            k.may = p.createTypedArray(KeyParameter.CREATOR);
            if (k.may == null) k.may = new KeyParameter[0];
            return k;
        } catch (java.io.IOException e) { return null; } finally { p.recycle(); }
    }
    private synchronized Key find(String name) {
        if (name == null) return null;
        if (last != null && name.equals(last.name)) return last;
        Key k = read(file(name));
        if (k != null) last = k;
        return k;
    }
    private synchronized Key find(KeyDescriptor d) {
        if (d == null) return null;
        if (d.domain == Domain.KEY_ID) {
            if (last != null && last.id == d.nspace) return last;
            File[] f = dir().listFiles();
            if (f != null) for (File x : f) { if (x.getName().endsWith(".new")) continue; Key k = read(x); if (k != null && k.id == d.nspace) { last = k; return k; } }
            return null;
        }
        return find(d.alias);
    }
    private synchronized void keep(Key k) {
        if (k.id == 0) k.id = idOf(k.name);
        if (k.mtime == 0) k.mtime = System.currentTimeMillis();
        Parcel p = Parcel.obtain();
        p.writeInt(2); p.writeLong(k.id); p.writeLong(k.mtime); p.writeString(k.name);
        p.writeByteArray(k.raw); p.writeByteArray(k.pub); p.writeByteArray(k.cert); p.writeByteArray(k.chain);
        p.writeTypedArray(k.may == null ? new KeyParameter[0] : k.may, 0);
        last = k;
        // whole or not at all: a key that is lost takes what it has locked with it
        File f = file(k.name), t = new File(f.getPath() + ".new");
        Apps.write(t, p.marshall());
        p.recycle();
        if (!t.renameTo(f)) android.util.Log.w("tinydroid", "key not kept: " + f);
    }
    private static byte[] random(int n) { byte[] b = new byte[n]; new SecureRandom().nextBytes(b); return b; }
    private static ServiceSpecificException err(int code) { return new ServiceSpecificException(code); }
    private static int wrong(String what, Exception e) { android.util.Log.w("tinydroid", "keystore, " + what + ": " + e); return ErrorCode.UNKNOWN_ERROR; }

    /** Without secure hardware all authorizations are enforced by software. */
    private static KeyMetadata meta(Key k) {
        KeyMetadata m = new KeyMetadata();
        m.key = new KeyDescriptor(); m.key.domain = Domain.KEY_ID; m.key.nspace = k.id;
        m.keySecurityLevel = SecurityLevel.SOFTWARE;
        m.certificate = k.cert;
        m.certificateChain = k.chain;
        m.modificationTimeMs = k.mtime;
        KeyParameter[] ps = k.may == null ? new KeyParameter[0] : k.may;
        Authorization[] auths = new Authorization[ps.length];
        for (int i = 0; i < ps.length; i++) { Authorization a = new Authorization(); a.securityLevel = SecurityLevel.SOFTWARE; a.keyParameter = ps[i]; auths[i] = a; }
        m.authorizations = auths;
        return m;
    }

    private final Level level = new Level();
    private final class Level extends IKeystoreSecurityLevel.Stub {
        public KeyMetadata generateKey(KeyDescriptor key, KeyDescriptor attestationKey, KeyParameter[] params, int flags, byte[] entropy) throws RemoteException {
            if (attestationKey != null || has(params, Tag.ATTESTATION_CHALLENGE)) throw err(ErrorCode.UNIMPLEMENTED);
            Key k = new Key();
            k.name = key.alias; k.id = idOf(k.name); k.may = copy(params);
            int alg = k.alg(), n = (int) uint(params, Tag.KEY_SIZE, -1);
            if (alg == Algorithm.EC && n < 0 && has(params, Tag.EC_CURVE)) {
                int c = one(params, Tag.EC_CURVE, -1);
                n = c == EcCurve.P_224 ? 224 : c == EcCurve.P_256 ? 256 : c == EcCurve.P_384 ? 384 : c == EcCurve.P_521 ? 521 : -1;
            }
            try {
                if (alg == Algorithm.AES) { if (n != 128 && n != 192 && n != 256) throw err(ErrorCode.UNSUPPORTED_KEY_SIZE); k.raw = random(n / 8); }
                else if (alg == Algorithm.TRIPLE_DES) { if (n != 168) throw err(ErrorCode.UNSUPPORTED_KEY_SIZE); k.raw = random(24); }
                else if (alg == Algorithm.HMAC) { if (n < 64 || n > 1024 || n % 8 != 0) throw err(ErrorCode.UNSUPPORTED_KEY_SIZE); k.raw = random(n / 8); }
                else if (alg == Algorithm.RSA || alg == Algorithm.EC) {
                    boolean rsa = alg == Algorithm.RSA;
                    KeyPairGenerator g = KeyPairGenerator.getInstance(rsa ? "RSA" : "EC", SSL);
                    if (rsa) g.initialize(new RSAKeyGenParameterSpec(n, BigInteger.valueOf(ulong(params, Tag.RSA_PUBLIC_EXPONENT, RSAKeyGenParameterSpec.F4.longValue()))));
                    else { if (n != 224 && n != 256 && n != 384 && n != 521) throw err(ErrorCode.UNSUPPORTED_KEY_SIZE); g.initialize(new ECGenParameterSpec(n == 256 ? "prime256v1" : "secp" + n + "r1")); }
                    KeyPair p = g.generateKeyPair();
                    k.raw = p.getPrivate().getEncoded(); k.pub = p.getPublic().getEncoded(); k.secret = p.getPrivate(); k.open = p.getPublic();
                } else throw err(ErrorCode.UNSUPPORTED_ALGORITHM);
            } catch (GeneralSecurityException e) { throw err(wrong("generate", e)); }
            return made(k, KeyOrigin.GENERATED, n);
        }
        public KeyMetadata importKey(KeyDescriptor key, KeyDescriptor attestationKey, KeyParameter[] params, int flags, byte[] data) throws RemoteException {
            if (attestationKey != null || has(params, Tag.ATTESTATION_CHALLENGE)) throw err(ErrorCode.UNIMPLEMENTED);
            Key k = new Key();
            k.name = key.alias; k.id = idOf(k.name); k.may = copy(params); k.raw = data;
            int alg = k.alg(), n = data.length * 8;
            try {
                if (alg == Algorithm.RSA || alg == Algorithm.EC) {
                    PrivateKey p = k.secret();
                    Class<?> h = Class.forName("com.android.org.conscrypt.OpenSSLKeyHolder");
                    java.lang.reflect.Method m = h.getDeclaredMethod("getOpenSSLKey"), q = m.getReturnType().getDeclaredMethod("getPublicKey");
                    m.setAccessible(true); q.setAccessible(true);
                    PublicKey o = (PublicKey) q.invoke(m.invoke(p));
                    k.pub = o.getEncoded();
                    if (o instanceof java.security.interfaces.RSAPublicKey) {
                        java.security.interfaces.RSAPublicKey r = (java.security.interfaces.RSAPublicKey) o;
                        n = r.getModulus().bitLength();
                        if (!has(k.may, Tag.RSA_PUBLIC_EXPONENT)) k.may = with(k.may, kp(Tag.RSA_PUBLIC_EXPONENT, KeyParameterValue.longInteger(r.getPublicExponent().longValue())));
                    } else n = ((java.security.interfaces.ECPublicKey) o).getParams().getCurve().getField().getFieldSize();
                } else {
                    if (alg == Algorithm.TRIPLE_DES && n == 192) n = 168;
                    else if (alg == Algorithm.AES ? n != 128 && n != 192 && n != 256 : alg != Algorithm.HMAC || n == 0) throw err(ErrorCode.UNSUPPORTED_KEY_SIZE);
                }
            } catch (InvalidKeySpecException e) { throw err(ErrorCode.INVALID_ARGUMENT); } catch (GeneralSecurityException | ReflectiveOperationException e) { throw err(wrong("import", e)); }
            if (uint(params, Tag.KEY_SIZE, n) != n) throw err(ErrorCode.IMPORT_PARAMETER_MISMATCH);
            return made(k, KeyOrigin.IMPORTED, n);
        }
        private KeyMetadata made(Key k, int from, int bits) {
            ArrayList<KeyParameter> extra = new ArrayList<>();
            if (!has(k.may, Tag.KEY_SIZE) && bits > 0) extra.add(kp(Tag.KEY_SIZE, KeyParameterValue.integer(bits)));
            extra.add(kp(Tag.ORIGIN, KeyParameterValue.origin(from)));
            extra.add(kp(Tag.CREATION_DATETIME, KeyParameterValue.dateTime(System.currentTimeMillis())));
            k.may = with(k.may, extra.toArray(new KeyParameter[0]));
            k.mtime = System.currentTimeMillis();
            keep(k);
            return meta(k);
        }
        public KeyMetadata importWrappedKey(KeyDescriptor key, KeyDescriptor wrappingKey, byte[] maskingKey, KeyParameter[] params, AuthenticatorSpec[] specs) { throw err(ErrorCode.HARDWARE_TYPE_UNAVAILABLE); }
        public EphemeralStorageKeyResponse convertStorageKeyToEphemeral(KeyDescriptor storageKey) { throw err(ErrorCode.UNIMPLEMENTED); }
        public void deleteKey(KeyDescriptor key) throws RemoteException { Keys.this.deleteKey(key); }
        public CreateOperationResponse createOperation(KeyDescriptor key, KeyParameter[] a, boolean forced) throws RemoteException {
            Key k = find(key);
            if (k == null || k.raw == null) throw err(ResponseCode.KEY_NOT_FOUND);
            int purpose = one(a, Tag.PURPOSE, -1);
            Op o = new Op();
            ArrayList<KeyParameter> out = new ArrayList<>();
            int r;
            try { r = start(o, k, purpose, a, out); }
            catch (InvalidKeyException | InvalidAlgorithmParameterException e) { wrong("begin", e); r = ErrorCode.INVALID_ARGUMENT; }
            catch (GeneralSecurityException e) { r = wrong("begin", e); }
            if (r != ErrorCode.OK) throw err(r);
            CreateOperationResponse res = new CreateOperationResponse();
            res.iOperation = o;
            res.parameters = wrap(out.toArray(new KeyParameter[0]));
            return res;
        }
        public int getInterfaceVersion() { return IKeystoreSecurityLevel.VERSION; }
        public String getInterfaceHash() { return IKeystoreSecurityLevel.HASH; }
    }

    // ---- IKeystoreService ----
    public IKeystoreSecurityLevel getSecurityLevel(int securityLevel) {
        if (securityLevel == SecurityLevel.STRONGBOX) throw err(ErrorCode.HARDWARE_TYPE_UNAVAILABLE);
        return level;
    }
    public KeyEntryResponse getKeyEntry(KeyDescriptor key) {
        Key k = find(key);
        if (k == null) throw err(ResponseCode.KEY_NOT_FOUND);
        KeyEntryResponse r = new KeyEntryResponse();
        r.iSecurityLevel = k.raw == null ? null : level;
        r.metadata = meta(k);
        return r;
    }
    public synchronized void updateSubcomponent(KeyDescriptor key, byte[] publicCert, byte[] certificateChain) {
        Key k = find(key);
        if (k == null) {
            if (key == null || key.alias == null) throw err(ResponseCode.KEY_NOT_FOUND);
            k = new Key(); k.name = key.alias; k.id = idOf(k.name); k.may = new KeyParameter[0];
        }
        k.cert = publicCert; k.chain = certificateChain; k.mtime = System.currentTimeMillis();
        keep(k);
    }
    public KeyDescriptor[] listEntries(int domain, long nspace) {
        ArrayList<KeyDescriptor> l = new ArrayList<>();
        File[] f = dir().listFiles();
        if (f != null) for (File x : f) {
            if (x.getName().endsWith(".new")) continue;
            Key k = read(x);
            if (k == null) continue;
            KeyDescriptor d = new KeyDescriptor(); d.domain = domain; d.nspace = nspace; d.alias = k.name;
            l.add(d);
        }
        return l.toArray(new KeyDescriptor[0]);
    }
    public synchronized void deleteKey(KeyDescriptor key) {
        Key k = find(key);
        if (k == null) throw err(ResponseCode.KEY_NOT_FOUND);
        if (last != null && last.id == k.id) last = null;
        if (!file(k.name).delete()) throw err(ResponseCode.KEY_NOT_FOUND);
    }
    public KeyDescriptor grant(KeyDescriptor key, int granteeUid, int accessVector) { throw err(ResponseCode.PERMISSION_DENIED); }
    public void ungrant(KeyDescriptor key, int granteeUid) { throw err(ResponseCode.PERMISSION_DENIED); }
    public int getInterfaceVersion() { return IKeystoreService.VERSION; }
    public String getInterfaceHash() { return IKeystoreService.HASH; }

    // ---- using them ----
    private static String digest(int d) {
        if (d == Digest.MD5) return "MD5";
        if (d == Digest.SHA1) return "SHA1";
        if (d == Digest.SHA_2_224) return "SHA224";
        if (d == Digest.SHA_2_256) return "SHA256";
        if (d == Digest.SHA_2_384) return "SHA384";
        if (d == Digest.SHA_2_512) return "SHA512";
        return "NONE";
    }
    private static int start(Op o, Key k, int purpose, KeyParameter[] a, ArrayList<KeyParameter> out) throws GeneralSecurityException {
        int alg = k.alg(), dgt = one(a, Tag.DIGEST, Digest.NONE), pad = one(a, Tag.PADDING, PaddingMode.NONE);
        boolean enc = purpose == KeyPurpose.ENCRYPT, sign = purpose == KeyPurpose.SIGN, pair = alg == Algorithm.RSA || alg == Algorithm.EC;
        // what is public needs no leave
        if (!pair || purpose == KeyPurpose.SIGN || purpose == KeyPurpose.DECRYPT) {
            if (!may(k.may, Tag.PURPOSE, purpose)) return ErrorCode.INCOMPATIBLE_PURPOSE;
            long now = System.currentTimeMillis(), d = date(k.may, Tag.ACTIVE_DATETIME);
            if (d != Long.MIN_VALUE && now < d) return ErrorCode.KEY_NOT_YET_VALID;
            d = date(k.may, enc || sign ? Tag.ORIGINATION_EXPIRE_DATETIME : Tag.USAGE_EXPIRE_DATETIME);
            if (d != Long.MIN_VALUE && now > d) return ErrorCode.KEY_EXPIRED;
            if (alg != Algorithm.AES && alg != Algorithm.TRIPLE_DES && has(a, Tag.DIGEST) && !may(k.may, Tag.DIGEST, dgt)) return ErrorCode.INCOMPATIBLE_DIGEST;
            if (alg != Algorithm.EC && alg != Algorithm.HMAC && !may(k.may, Tag.PADDING, pad)) return ErrorCode.INCOMPATIBLE_PADDING_MODE;
        }
        o.check = purpose == KeyPurpose.VERIFY;
        if (alg == Algorithm.AES || alg == Algorithm.TRIPLE_DES) {
            int mode = one(a, Tag.BLOCK_MODE, -1);
            if (!may(k.may, Tag.BLOCK_MODE, mode)) return ErrorCode.INCOMPATIBLE_BLOCK_MODE;
            byte[] iv = bytes(a, Tag.NONCE);
            int n = mode == BlockMode.ECB ? 0 : mode == BlockMode.GCM ? 12 : alg == Algorithm.AES ? 16 : 8;
            if (n == 0) iv = null;
            else if (iv == null) { if (!enc) return ErrorCode.MISSING_NONCE; iv = random(n); }
            else if (enc && !bool(k.may, Tag.CALLER_NONCE)) return ErrorCode.CALLER_NONCE_PROHIBITED;
            else if (iv.length != n) return ErrorCode.INVALID_NONCE;
            AlgorithmParameterSpec p = iv == null ? null : new IvParameterSpec(iv);
            if (mode == BlockMode.GCM) {
                int t = (int) uint(a, Tag.MAC_LENGTH, -1);
                if (t < 0) return ErrorCode.MISSING_MAC_LENGTH;
                if (t % 8 != 0 || t < 96 || t > 128) return ErrorCode.UNSUPPORTED_MAC_LENGTH;
                if (t < uint(k.may, Tag.MIN_MAC_LENGTH, 0)) return ErrorCode.INVALID_MAC_LENGTH;
                p = new GCMParameterSpec(t, iv);
            }
            String t = alg == Algorithm.AES ? "AES" : "DESede";
            o.c = Cipher.getInstance(t + "/" + (mode == BlockMode.ECB ? "ECB" : mode == BlockMode.CBC ? "CBC" : mode == BlockMode.CTR ? "CTR" : "GCM") + (pad == PaddingMode.PKCS7 ? "/PKCS5Padding" : "/NoPadding"), SSL);
            o.c.init(enc ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, new SecretKeySpec(k.raw, t), p);
            if (enc && iv != null) out.add(kp(Tag.NONCE, KeyParameterValue.blob(iv)));
            return ErrorCode.OK;
        }
        if (alg == Algorithm.HMAC) {
            String t = "Hmac" + digest(dgt);
            o.m = Mac.getInstance(t, SSL);
            o.m.init(new SecretKeySpec(k.raw, t));
            o.bits = (int) uint(a, Tag.MAC_LENGTH, o.m.getMacLength() * 8);
            if (o.bits % 8 != 0 || o.bits > o.m.getMacLength() * 8) return ErrorCode.UNSUPPORTED_MAC_LENGTH;
            return o.bits < uint(k.may, Tag.MIN_MAC_LENGTH, 0) ? ErrorCode.INVALID_MAC_LENGTH : ErrorCode.OK;
        }
        if (alg == Algorithm.EC) o.s = Signature.getInstance(digest(dgt) + "withECDSA", SSL);
        else if (alg == Algorithm.RSA) {
            if (sign || o.check) {
                if (pad == PaddingMode.RSA_PSS && dgt != Digest.NONE) o.s = Signature.getInstance(digest(dgt) + "withRSA/PSS", SSL);
                else if (pad == PaddingMode.RSA_PKCS1_1_5_SIGN) o.s = Signature.getInstance(digest(dgt) + "withRSA", SSL);
                // the bare arithmetic: TLS does the padding for PSS itself when it shows who the app is
                else if (sign && pad == PaddingMode.NONE && dgt == Digest.NONE) { o.c = Cipher.getInstance("RSA/ECB/NoPadding", SSL); o.c.init(Cipher.ENCRYPT_MODE, k.secret()); return ErrorCode.OK; }
                else return ErrorCode.UNSUPPORTED_PADDING_MODE;
            } else {
                String t = pad == PaddingMode.NONE ? "NoPadding" : pad == PaddingMode.RSA_PKCS1_1_5_ENCRYPT ? "PKCS1Padding" : pad == PaddingMode.RSA_OAEP ? "OAEPPadding" : null;
                if (t == null) return ErrorCode.UNSUPPORTED_PADDING_MODE;
                o.c = Cipher.getInstance("RSA/ECB/" + t, SSL);
                AlgorithmParameterSpec p = pad == PaddingMode.RSA_OAEP ? new OAEPParameterSpec(dgt == Digest.SHA1 ? "SHA-1" : dgt == Digest.MD5 ? "MD5" : digest(dgt).replace("SHA", "SHA-"), "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT) : null;
                if (enc) o.c.init(Cipher.ENCRYPT_MODE, k.open(), p); else o.c.init(Cipher.DECRYPT_MODE, k.secret(), p);
                return ErrorCode.OK;
            }
        } else return ErrorCode.UNSUPPORTED_ALGORITHM;
        if (o.check) o.s.initVerify(k.open()); else o.s.initSign(k.secret());
        return ErrorCode.OK;
    }
    /** What the framework makes its exceptions of. */
    private static int why(GeneralSecurityException e) { return e instanceof AEADBadTagException ? ErrorCode.VERIFICATION_FAILED : e instanceof BadPaddingException ? ErrorCode.INVALID_ARGUMENT : e instanceof IllegalBlockSizeException ? ErrorCode.INVALID_INPUT_LENGTH : wrong("operation", e); }

    private static final class Op extends IKeystoreOperation.Stub {
        Cipher c; Signature s; Mac m; int bits; boolean check, dead;
        public void updateAad(byte[] aadInput) {
            if (dead) throw err(ErrorCode.INVALID_OPERATION_HANDLE);
            if (aadInput != null && aadInput.length > 0 && c != null) c.updateAAD(aadInput);
        }
        public byte[] update(byte[] in) {
            if (dead) throw err(ErrorCode.INVALID_OPERATION_HANDLE);
            try {
                if (in == null || in.length == 0) return null;
                if (c != null) return c.update(in);
                if (s != null) s.update(in); else m.update(in);
                return null;
            } catch (Exception e) { dead = true; throw err(e instanceof GeneralSecurityException ? why((GeneralSecurityException) e) : wrong("update", e)); }
        }
        public byte[] finish(byte[] in, byte[] sig) {
            if (dead) throw err(ErrorCode.INVALID_OPERATION_HANDLE);
            dead = true;
            try {
                byte[] head = null;
                if (in != null && in.length > 0) {
                    if (c != null) head = c.update(in);
                    else if (s != null) s.update(in); else m.update(in);
                }
                if (s != null) { if (check) { if (!s.verify(sig)) throw err(ErrorCode.VERIFICATION_FAILED); return null; } return s.sign(); }
                if (m != null) { byte[] r = Arrays.copyOf(m.doFinal(), bits / 8); if (check) { if (!MessageDigest.isEqual(r, sig)) throw err(ErrorCode.VERIFICATION_FAILED); return null; } return r; }
                byte[] r = c.doFinal();
                if (head != null && head.length > 0) { byte[] b = Arrays.copyOf(head, head.length + r.length); System.arraycopy(r, 0, b, head.length, r.length); r = b; }
                return r;
            } catch (ServiceSpecificException e) { throw e; }
            catch (SignatureException e) { if (check) throw err(ErrorCode.VERIFICATION_FAILED); throw err(wrong("sign", e)); }
            catch (GeneralSecurityException e) { throw err(why(e)); }
        }
        public void abort() { dead = true; }
        public int getInterfaceVersion() { return IKeystoreOperation.VERSION; }
        public String getInterfaceHash() { return IKeystoreOperation.HASH; }
    }
}
