import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.io.File;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Окно: выбираем файл и действие, нажимаем «Выполнить».
 * Запуск: main() этого класса (в IntelliJ — зелёный треугольник рядом с main).
 */
public class EcpGui extends JFrame {

    /** Действия: название, подпись поля ключа (null — ключ не нужен). */
    private enum Op {
        HASH("Посчитать хэш SHA-256", null),
        KEYGEN("Создать пару ключей RSA", null),
        SIGN("Подписать файл", "Закрытый ключ (.key):"),
        VERIFY("Проверить подпись", "Открытый ключ (.pub):"),
        ENCRYPT("Зашифровать файл", "Открытый ключ получателя (.pub):"),
        DECRYPT("Расшифровать файл", "Закрытый ключ (.key):");

        final String title, keyLabel;

        Op(String title, String keyLabel) {
            this.title = title;
            this.keyLabel = keyLabel;
        }

        @Override
        public String toString() {
            return title;
        }
    }

    private final JTextField fileField = new JTextField();
    private final JTextField keyField = new JTextField();
    private final JTextField sigField = new JTextField();
    private final JLabel fileLabel = new JLabel("Файл:");
    private final JLabel keyLabel = new JLabel();
    private final JLabel sigLabel = new JLabel("Подпись (.sig):");
    private final JButton fileBtn = new JButton("Обзор…");
    private final JButton keyBtn = new JButton("Обзор…");
    private final JButton sigBtn = new JButton("Обзор…");
    private final JComboBox<Op> opBox = new JComboBox<>(Op.values());
    private final JButton runBtn = new JButton("Выполнить");
    private final JTextArea log = new JTextArea();
    private File lastDir = new File(System.getProperty("user.home"));

    public EcpGui() {
        super("ЭЦП: подпись и шифрование файлов");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(12, 12, 6, 12));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(4, 4, 4, 4);
        c.fill = GridBagConstraints.HORIZONTAL;

        c.gridy = 0; c.gridx = 0; c.weightx = 0; c.gridwidth = 1; form.add(new JLabel("Действие:"), c);
        c.gridx = 1; c.weightx = 1; c.gridwidth = 2; form.add(opBox, c);
        addRow(form, c, 1, fileLabel, fileField, fileBtn);
        addRow(form, c, 2, keyLabel, keyField, keyBtn);
        addRow(form, c, 3, sigLabel, sigField, sigBtn);

        c.gridy = 4; c.gridx = 1; c.gridwidth = 2; c.weightx = 1; c.anchor = GridBagConstraints.EAST;
        c.fill = GridBagConstraints.NONE;
        form.add(runBtn, c);

        log.setEditable(false);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        log.setLineWrap(true);
        JScrollPane scroll = new JScrollPane(log);
        scroll.setBorder(BorderFactory.createTitledBorder("Результат"));
        scroll.setPreferredSize(new Dimension(640, 260));

        add(form, BorderLayout.NORTH);
        add(scroll, BorderLayout.CENTER);

        fileBtn.addActionListener(e -> choose(fileField, null));
        keyBtn.addActionListener(e -> choose(keyField, currentOp() == Op.VERIFY || currentOp() == Op.ENCRYPT ? "pub" : "key"));
        sigBtn.addActionListener(e -> choose(sigField, "sig"));
        opBox.addActionListener(e -> refresh());
        runBtn.addActionListener(e -> run());
        fileField.getDocument().addDocumentListener(new SimpleDoc(this::guessSig));
        enableDrop(fileField);
        enableDrop(keyField);

        redirectStdout();
        refresh();
        pack();
        setMinimumSize(getSize());
        setLocationRelativeTo(null);
    }

    private static void addRow(JPanel p, GridBagConstraints c, int row, JLabel l, JTextField f, JButton b) {
        c.fill = GridBagConstraints.HORIZONTAL; c.anchor = GridBagConstraints.CENTER; c.gridy = row;
        c.gridx = 0; c.weightx = 0; c.gridwidth = 1; p.add(l, c);
        c.gridx = 1; c.weightx = 1; p.add(f, c);
        c.gridx = 2; c.weightx = 0; p.add(b, c);
    }

    private Op currentOp() {
        return (Op) opBox.getSelectedItem();
    }

    /** Показываем только те поля, которые нужны выбранному действию. */
    private void refresh() {
        Op op = currentOp();
        boolean needFile = op != Op.KEYGEN;
        fileLabel.setText(op == Op.DECRYPT ? "Файл (.enc):" : "Файл:");
        for (JComponent x : new JComponent[]{fileLabel, fileField, fileBtn}) x.setVisible(needFile);
        boolean needKey = op.keyLabel != null;
        keyLabel.setText(op.keyLabel == null ? "" : op.keyLabel);
        for (JComponent x : new JComponent[]{keyLabel, keyField, keyBtn}) x.setVisible(needKey);
        boolean needSig = op == Op.VERIFY;
        for (JComponent x : new JComponent[]{sigLabel, sigField, sigBtn}) x.setVisible(needSig);
        guessSig();
        pack();
    }

    /** Для проверки подставляем «файл.sig», если такой лежит рядом. */
    private void guessSig() {
        if (currentOp() != Op.VERIFY) return;
        String f = fileField.getText().trim();
        if (!f.isEmpty() && Files.exists(Path.of(f + ".sig"))) sigField.setText(f + ".sig");
    }

    private void choose(JTextField target, String ext) {
        JFileChooser fc = new JFileChooser(lastDir);
        if (ext != null) fc.setFileFilter(new FileNameExtensionFilter("*." + ext, ext));
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            lastDir = fc.getCurrentDirectory();
            target.setText(fc.getSelectedFile().getAbsolutePath());
        }
    }

    private void enableDrop(JTextField field) {
        field.setTransferHandler(new TransferHandler() {
            @Override public boolean canImport(TransferSupport s) {
                return s.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
            }

            @Override @SuppressWarnings("unchecked")
            public boolean importData(TransferSupport s) {
                try {
                    List<File> files = (List<File>) s.getTransferable().getTransferData(DataFlavor.javaFileListFlavor);
                    if (!files.isEmpty()) field.setText(files.get(0).getAbsolutePath());
                    return true;
                } catch (Exception e) {
                    return false;
                }
            }
        });
    }

    /** Всё, что печатает EcpDemo через System.out, попадает в окно результата. */
    private void redirectStdout() {
        OutputStream os = new OutputStream() {
            private final java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();

            @Override public synchronized void write(int b) {
                buf.write(b);
                if (b == '\n') flush();
            }

            @Override public synchronized void flush() {
                if (buf.size() == 0) return;
                String s = buf.toString(StandardCharsets.UTF_8);
                buf.reset();
                SwingUtilities.invokeLater(() -> {
                    log.append(s);
                    log.setCaretPosition(log.getDocument().getLength());
                });
            }
        };
        System.setOut(new PrintStream(os, true, StandardCharsets.UTF_8));
    }

    private void run() {
        Op op = currentOp();
        String file = fileField.getText().trim(), key = keyField.getText().trim(), sig = sigField.getText().trim();
        try {
            if (op != Op.KEYGEN && !Files.isRegularFile(Path.of(file))) throw new IllegalArgumentException("Выберите существующий файл");
            if (op.keyLabel != null && !Files.isRegularFile(Path.of(key))) throw new IllegalArgumentException("Выберите файл ключа");
            if (op == Op.VERIFY && !Files.isRegularFile(Path.of(sig))) throw new IllegalArgumentException("Выберите файл подписи (.sig)");
        } catch (IllegalArgumentException e) {
            JOptionPane.showMessageDialog(this, e.getMessage(), "Не хватает данных", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String keyBase = null;
        if (op == Op.KEYGEN) {
            JFileChooser fc = new JFileChooser(lastDir);
            fc.setDialogTitle("Имя для ключей (будут созданы имя.pub и имя.key)");
            if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
            keyBase = fc.getSelectedFile().getAbsolutePath();
            lastDir = fc.getCurrentDirectory();
        }

        runBtn.setEnabled(false);
        final String kb = keyBase;
        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                System.out.println("--- " + op.title + " ---");
                perform(op, file, key, sig, kb);
                return null;
            }

            @Override protected void done() {
                runBtn.setEnabled(true);
                try {
                    get();
                } catch (Exception e) {
                    Throwable t = e.getCause() != null ? e.getCause() : e;
                    System.out.println("ОШИБКА: " + t.getClass().getSimpleName() + (t.getMessage() != null ? " — " + t.getMessage() : ""));
                }
                System.out.println();
            }
        }.execute();
    }

    /** Окно только выбирает операцию; вся криптография — в RSA, Signer, Verifier, Encryptor, Decryptor. */
    private static void perform(Op op, String file, String key, String sig, String keyBase) throws Exception {
        switch (op) {
            case HASH -> System.out.println("SHA-256: " + RSA.hex(RSA.sha256(Files.readAllBytes(Path.of(file)))));
            case KEYGEN -> {
                RSA pair = RSA.generate();
                pair.savePublic(Path.of(keyBase + ".pub"));
                pair.savePrivate(Path.of(keyBase + ".key"));
                System.out.println("Созданы ключи (RSA, " + pair.n.bitLength() + " бит): " + keyBase + ".pub, " + keyBase + ".key");
                System.out.println("Отпечаток открытого ключа (SHA-256): " + pair.fingerprint());
                System.out.println("Отпечаток сверьте с получателем по другому каналу. Файл .key никому не передавайте.");
            }
            case SIGN -> {
                byte[] data = Files.readAllBytes(Path.of(file));
                Files.write(Path.of(file + ".sig"), new Signer(RSA.loadPrivate(Path.of(key))).sign(data));
                System.out.println("SHA-256 файла: " + RSA.hex(RSA.sha256(data)));
                System.out.println("Подпись записана в " + file + ".sig");
            }
            case VERIFY -> {
                boolean ok = new Verifier(RSA.loadPublic(Path.of(key)))
                        .verify(Files.readAllBytes(Path.of(file)), Files.readAllBytes(Path.of(sig)));
                System.out.println(ok ? "ПОДПИСЬ ВЕРНА: файл не изменялся, подписан владельцем закрытого ключа"
                                      : "ПОДПИСЬ НЕВЕРНА: файл изменён или подписан другим ключом");
            }
            case ENCRYPT -> {
                if (file.toLowerCase().endsWith(".sig"))
                    System.out.println("ВНИМАНИЕ: вы шифруете файл подписи. Обычно шифруют исходный файл, а .sig отправляют рядом как есть.");
                byte[] enc = new Encryptor(RSA.loadPublic(Path.of(key))).encrypt(Files.readAllBytes(Path.of(file)));
                Files.write(Path.of(file + ".enc"), enc);
                System.out.println("Зашифровано: " + file + ".enc (" + enc.length + " байт)");
            }
            case DECRYPT -> {
                Path in = Path.of(file).toAbsolutePath();
                Path out = in.resolveSibling("расшифрован_" + in.getFileName().toString().replaceFirst("\\.enc$", ""));
                Files.write(out, new Decryptor(RSA.loadPrivate(Path.of(key))).decrypt(Files.readAllBytes(in)));
                System.out.println("Расшифровано: " + out);
            }
        }
    }

    /** Минимальный DocumentListener с одним обработчиком. */
    private record SimpleDoc(Runnable r) implements javax.swing.event.DocumentListener {
        public void insertUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
        public void removeUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
        public void changedUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
            }
            new EcpGui().setVisible(true);
        });
    }

}

