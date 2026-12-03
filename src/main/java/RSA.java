import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * Ядро собственного RSA: ключи (n, e, d), их генерация и хранение, математика и дополнение PKCS#1 v1.5.
 * Из библиотек только BigInteger, SecureRandom и SHA-256.
 * Открытый ключ: d == null. Закрытый ключ: есть d.
 */
public class RSA {

    static final SecureRandom RND = new SecureRandom();
    static final BigInteger E = BigInteger.valueOf(65537);
    static final int BITS = 2048;
    private static final String PUB = "MYRSA PUBLIC", PRIV = "MYRSA PRIVATE";
    /** Префикс DigestInfo для SHA-256: «дальше лежит SHA-256». */
    private static final byte[] SHA256_PREFIX = HexFormat.of().parseHex("3031300d060960864801650304020105000420");
    private static final int[] SMALL = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97};

    final BigInteger n, e, d;

    RSA(BigInteger n, BigInteger e, BigInteger d) {
        this.n = n;
        this.e = e;
        this.d = d;
    }

    /** Размер модуля в байтах (для 2048 бит — 256). */
    int size() {
        return (n.bitLength() + 7) / 8;
    }

    /** Операция открытого ключа: x^e mod n. */
    BigInteger usePublic(BigInteger x) {
        return powMod(x, e, n);
    }

    /** Операция закрытого ключа: x^d mod n. */
    BigInteger usePrivate(BigInteger x) {
        if (d == null) throw new IllegalStateException("Нужен закрытый ключ");
        return powMod(x, d, n);
    }

    // ===================== ключи =====================

    /** Создаёт ключи: p, q — простые по 1024 бита; n = p*q; d = e^-1 mod (p-1)(q-1). */
    static RSA generate() {
        BigInteger p, q, phi;
        do {
            p = randomPrime(BITS / 2);
            q = randomPrime(BITS / 2);
            phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        } while (p.equals(q) || !phi.gcd(E).equals(BigInteger.ONE));
        return new RSA(p.multiply(q), E, invMod(E, phi));
    }

    String publicText() {
        return PUB + "\n" + n.toString(16) + "\n" + e.toString(16) + "\n";
    }

    String privateText() {
        return PRIV + "\n" + n.toString(16) + "\n" + d.toString(16) + "\n";
    }

    void savePublic(Path path) throws IOException {
        Files.writeString(path, publicText());
    }

    void savePrivate(Path path) throws IOException {
        Files.writeString(path, privateText());
    }

    /** Отпечаток открытого ключа: SHA-256 от текста .pub. Его сверяют по другому каналу связи. */
    String fingerprint() {
        return hex(sha256(publicText().getBytes(StandardCharsets.UTF_8)));
    }

    static RSA loadPublic(Path path) throws IOException {
        BigInteger[] v = read(path, PUB, "открытый ключ (.pub)");
        return new RSA(v[0], v[1], null);
    }

    static RSA loadPrivate(Path path) throws IOException {
        BigInteger[] v = read(path, PRIV, "закрытый ключ (.key)");
        return new RSA(v[0], E, v[1]);
    }

    private static BigInteger[] read(Path path, String header, String what) throws IOException {
        List<String> l = Files.readAllLines(path);
        if (l.size() < 3 || !l.get(0).trim().equals(header))
            throw new IllegalArgumentException("Это не " + what + " (нужен файл, созданный этой программой)");
        return new BigInteger[]{new BigInteger(l.get(1).trim(), 16), new BigInteger(l.get(2).trim(), 16)};
    }

    // ===================== математика =====================

    /** Возведение в степень по модулю методом квадратов: b^e mod m. */
    static BigInteger powMod(BigInteger b, BigInteger e, BigInteger m) {
        BigInteger r = BigInteger.ONE;
        b = b.mod(m);
        for (int i = e.bitLength() - 1; i >= 0; i--) {
            r = r.multiply(r).mod(m);                    // квадрат
            if (e.testBit(i)) r = r.multiply(b).mod(m);  // бит равен 1 — умножаем на основание
        }
        return r;
    }

    /** Обратное число a^-1 mod m расширенным алгоритмом Евклида. */
    static BigInteger invMod(BigInteger a, BigInteger m) {
        BigInteger r0 = m, r1 = a.mod(m), t0 = BigInteger.ZERO, t1 = BigInteger.ONE;
        while (r1.signum() != 0) {
            BigInteger q = r0.divide(r1);
            BigInteger r2 = r0.subtract(q.multiply(r1));
            BigInteger t2 = t0.subtract(q.multiply(t1));
            r0 = r1; r1 = r2; t0 = t1; t1 = t2;
        }
        if (!r0.equals(BigInteger.ONE)) throw new ArithmeticException("обратного числа не существует");
        return t0.mod(m);
    }

    /** Тест Миллера — Рабина: ошибка для составного числа не чаще 4^-rounds. */
    static boolean isPrime(BigInteger n, int rounds) {
        for (int p : SMALL) {
            BigInteger bp = BigInteger.valueOf(p);
            if (n.equals(bp)) return true;
            if (n.mod(bp).signum() == 0) return false;
        }
        BigInteger nm1 = n.subtract(BigInteger.ONE);
        int s = nm1.getLowestSetBit();                   // n-1 = 2^s * d, d нечётно
        BigInteger d = nm1.shiftRight(s);
        for (int i = 0; i < rounds; i++) {
            BigInteger a;
            do { a = new BigInteger(n.bitLength(), RND); } while (a.compareTo(BigInteger.TWO) < 0 || a.compareTo(nm1) >= 0);
            BigInteger x = powMod(a, d, n);
            if (x.equals(BigInteger.ONE) || x.equals(nm1)) continue;
            boolean composite = true;
            for (int r = 1; r < s; r++) {
                x = x.multiply(x).mod(n);
                if (x.equals(nm1)) { composite = false; break; }
            }
            if (composite) return false;
        }
        return true;
    }

    static BigInteger randomPrime(int bits) {
        while (true) {
            BigInteger c = new BigInteger(bits, RND).setBit(bits - 1).setBit(bits - 2).setBit(0);
            if (isPrime(c, 24)) return c;
        }
    }

    // ===================== байты и хэш =====================

    static byte[] toBytes(BigInteger x, int len) {
        byte[] b = x.toByteArray(), out = new byte[len];
        int skip = (b.length > 1 && b[0] == 0) ? 1 : 0;
        System.arraycopy(b, skip, out, len - (b.length - skip), b.length - skip);
        return out;
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    static String hex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }

    // ===================== дополнение PKCS#1 v1.5 =====================

    /** 00 01 FF…FF 00 DigestInfo(хэш) — блок для подписи. */
    static byte[] signatureBlock(byte[] data, int k) {
        byte[] hash = sha256(data), t = new byte[SHA256_PREFIX.length + hash.length];
        System.arraycopy(SHA256_PREFIX, 0, t, 0, SHA256_PREFIX.length);
        System.arraycopy(hash, 0, t, SHA256_PREFIX.length, hash.length);
        byte[] em = new byte[k];
        em[1] = 1;
        Arrays.fill(em, 2, k - t.length - 1, (byte) 0xFF);
        System.arraycopy(t, 0, em, k - t.length, t.length);
        return em;
    }

    /** 00 02 [случайные ненулевые байты] 00 [данные] — блок для шифрования. */
    static byte[] encryptionBlock(byte[] data, int pos, int len, int k) {
        byte[] em = new byte[k];
        em[1] = 2;
        for (int i = 2; i < k - len - 1; i++) {
            byte b;
            do { b = (byte) RND.nextInt(256); } while (b == 0);
            em[i] = b;
        }
        System.arraycopy(data, pos, em, k - len, len);
        return em;
    }

    /** Снимает дополнение; при неверном ключе блок не будет иметь нужной формы. */
    static byte[] unpad(byte[] em) {
        int i = 2;
        while (i < em.length && em[i] != 0) i++;
        if (em[0] != 0 || em[1] != 2 || i < 10 || i >= em.length)
            throw new IllegalArgumentException("Не удалось расшифровать: неверный ключ или повреждённый файл");
        return Arrays.copyOfRange(em, i + 1, em.length);
    }
}
