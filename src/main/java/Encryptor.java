import java.io.ByteArrayOutputStream;
import java.math.BigInteger;

/** Шифрование открытым ключом получателя: файл режется на куски по k-11 байт, каждый дополняется и шифруется c = EM^e mod n. */
public class Encryptor {

    private final RSA key;

    public Encryptor(RSA publicKey) {
        this.key = publicKey;
    }

    public byte[] encrypt(byte[] data) {
        int k = key.size(), max = k - 11, pos = 0;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        do {                                            // пустой файл тоже даёт один блок
            int len = Math.min(max, data.length - pos);
            byte[] em = RSA.encryptionBlock(data, pos, len, k);
            out.writeBytes(RSA.toBytes(key.usePublic(new BigInteger(1, em)), k));
            pos += len;
        } while (pos < data.length);
        return out.toByteArray();
    }
}
