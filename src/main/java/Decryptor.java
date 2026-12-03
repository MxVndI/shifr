import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.Arrays;

/** Расшифрование закрытым ключом: EM = c^d mod n, затем снимаем дополнение. */
public class Decryptor {

    private final RSA key;

    public Decryptor(RSA privateKey) {
        this.key = privateKey;
    }

    public byte[] decrypt(byte[] encrypted) {
        int k = key.size();
        if (encrypted.length == 0 || encrypted.length % k != 0)
            throw new IllegalArgumentException("Файл не похож на зашифрованный этим ключом (длина не кратна " + k + ")");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int pos = 0; pos < encrypted.length; pos += k) {
            BigInteger c = new BigInteger(1, Arrays.copyOfRange(encrypted, pos, pos + k));
            if (c.compareTo(key.n) >= 0) throw new IllegalArgumentException("Неверный ключ: блок больше модуля");
            out.writeBytes(RSA.unpad(RSA.toBytes(key.usePrivate(c), k)));
        }
        return out.toByteArray();
    }
}
