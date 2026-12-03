import java.math.BigInteger;

/** Подпись закрытым ключом: s = EM^d mod n, где EM — упакованный SHA-256 файла. */
public class Signer {

    private final RSA key;

    public Signer(RSA privateKey) {
        this.key = privateKey;
    }

    public byte[] sign(byte[] data) {
        int k = key.size();
        return RSA.toBytes(key.usePrivate(new BigInteger(1, RSA.signatureBlock(data, k))), k);
    }
}
