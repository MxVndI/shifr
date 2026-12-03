import java.math.BigInteger;
import java.security.MessageDigest;

/** Проверка подписи открытым ключом: EM' = s^e mod n сравниваем с блоком, собранным из хэша файла. */
public class Verifier {

    private final RSA key;

    public Verifier(RSA publicKey) {
        this.key = publicKey;
    }

    public boolean verify(byte[] data, byte[] signature) {
        int k = key.size();
        if (signature.length != k) return false;
        BigInteger s = new BigInteger(1, signature);
        if (s.compareTo(key.n) >= 0) return false;
        return MessageDigest.isEqual(RSA.toBytes(key.usePublic(s), k), RSA.signatureBlock(data, k));
    }
}
