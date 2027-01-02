#!/usr/bin/env node

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { javaModules } from './audit-maven-release.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..');
const javaRoot = path.join(repoRoot, 'packages', 'java');
const javaPom = path.join(javaRoot, 'pom.xml');

function javaTool(name) {
  const exe = process.platform === 'win32' ? `${name}.exe` : name;
  return process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME, 'bin', exe) : exe;
}

function runMaven(args) {
  const cmd = process.platform === 'win32' ? (process.env.ComSpec ?? 'cmd.exe') : 'mvn';
  const finalArgs = process.platform === 'win32'
    ? ['/d', '/s', '/c', ['mvn', ...args].map((v) => (/[\s&()^|<>]/.test(v) ? `"${v}"` : v)).join(' ')]
    : args;
  execFileSync(cmd, finalArgs, { cwd: repoRoot, stdio: 'inherit' });
}

async function collectFiles(dir, suffix) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...await collectFiles(full, suffix));
    else if (entry.isFile() && entry.name.endsWith(suffix)) out.push(full);
  }
  return out.sort();
}

const legacyJavaConsumerSource = `
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.HexCodec;
import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.core.SM2SignatureFormat;
import cn.gmkit.core.SM2SignatureInputFormat;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.integration.SM2Sm4Hybrid;
import cn.gmkit.integration.SM2Sm4HybridPayload;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2KeyPair;
import cn.gmkit.sm2.SM2SignOptions;
import cn.gmkit.sm2.SM2Util;
import cn.gmkit.sm2.SM2VerifyOptions;
import cn.gmkit.sm3.SM3;
import cn.gmkit.sm3.SM3Util;
import cn.gmkit.sm4.SM4;
import cn.gmkit.sm4.SM4CipherResult;
import cn.gmkit.sm4.SM4Options;
import cn.gmkit.sm4.SM4Util;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9Signature;
import cn.gmkit.zuc.ZUC;
import cn.gmkit.zuc.ZUCUtil;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class LegacyJava0101Consumer {
    public static void main(String[] args) {
        // 1) SM2 构造器、重载、C1C3C2/C1C2C3 密文布局与空/null userId 兼容
        SM2 sm2 = new SM2();
        SM2KeyPair kp = sm2.generateKeyPair();
        String msg = "gmkit-0.10.1-binary-compat";

        String sigNullId = sm2.signHex(kp.privateKey(), msg, SM2SignOptions.builder().userId(null).build());
        if (!sm2.verify(kp.publicKey(), msg, sigNullId, SM2VerifyOptions.builder().userId("").build())) {
            throw new IllegalStateException("Empty/null userId default fallback broken");
        }
        String sigDer = SM2Util.signHex(kp.privateKey(), msg.getBytes(StandardCharsets.UTF_8),
            SM2SignOptions.builder().signatureFormat(SM2SignatureFormat.DER).userId("").build());
        if (!SM2Util.verify(kp.publicKey(), msg.getBytes(StandardCharsets.UTF_8), sigDer,
            SM2VerifyOptions.builder().signatureFormat(SM2SignatureInputFormat.DER).build())) {
            throw new IllegalStateException("DER sign/verify overload broken");
        }

        for (SM2CipherMode layout : new SM2CipherMode[]{SM2CipherMode.C1C3C2, SM2CipherMode.C1C2C3}) {
            String cipherHex = sm2.encryptHex(kp.publicKey(), msg, layout);
            if (!msg.equals(sm2.decryptToUtf8(kp.privateKey(), cipherHex, layout))) {
                throw new IllegalStateException("SM2 ciphertext layout broken: " + layout);
            }
        }

        // 2) SM3 与 SM4 构造器/重载/AEAD
        SM3 sm3 = new SM3();
        if (!"66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0".equals(sm3.digestHex("abc"))
            || !sm3.digestHex("abc").equals(SM3Util.digestHex("abc"))) {
            throw new IllegalStateException("SM3 digest compatibility broken");
        }

        byte[] sm4Key = HexCodec.decodeStrict("0123456789abcdeffedcba9876543210", "key");
        byte[] gcmIv = HexCodec.decodeStrict("000102030405060708090a0b", "iv");
        SM4 sm4 = new SM4();
        SM4Options gcmEnc = SM4Options.builder()
            .mode(SM4CipherMode.GCM).padding(SM4Padding.NONE).iv(gcmIv).aad("aad".getBytes(StandardCharsets.UTF_8)).build();
        SM4CipherResult res = sm4.encrypt(sm4Key, msg.getBytes(StandardCharsets.UTF_8), gcmEnc);
        SM4Options gcmDec = SM4Options.builder()
            .mode(SM4CipherMode.GCM).padding(SM4Padding.NONE).iv(gcmIv).aad("aad".getBytes(StandardCharsets.UTF_8)).tag(res.tag()).build();
        if (!msg.equals(SM4Util.decryptToUtf8(sm4Key, res.ciphertext(), gcmDec))) {
            throw new IllegalStateException("SM4 GCM compatibility broken");
        }

        // 3) ZUC、混合加密与统一 GmkitException 异常语义
        if (!"27bede74018082da".equals(ZUC.keystreamHex("00000000000000000000000000000000", "00000000000000000000000000000000", 8))
            || !ZUCUtil.encryptHex("00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100", "abc")
                .equals(ZUC.encryptHex("00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100", "abc"))) {
            throw new IllegalStateException("ZUC compatibility broken");
        }

        SM2Sm4Hybrid hybrid = new SM2Sm4Hybrid();
        SM2Sm4HybridPayload payload = hybrid.encrypt(kp.publicKey(), msg.getBytes(StandardCharsets.UTF_8));
        if (!Arrays.equals(msg.getBytes(StandardCharsets.UTF_8), hybrid.decrypt(kp.privateKey(), payload))) {
            throw new IllegalStateException("SM2Sm4Hybrid compatibility broken");
        }

        boolean caughtUnified = false;
        try {
            SM4Util.encrypt(new byte[3], new byte[16], null);
        } catch (GmkitException expected) {
            caughtUnified = true;
        }
        if (!caughtUnified) {
            throw new IllegalStateException("Expected GmkitException for invalid key");
        }

        // 4) SM9 平台诊断与 AutoCloseable / reset 签名二进制链接兼容
        String platform = SM9.nativePlatform();
        if (platform == null || platform.isEmpty()) {
            throw new IllegalStateException("SM9.nativePlatform() returned empty");
        }
        if (!SM9.isAvailable()) {
            throw new IllegalStateException(SM9.nativeLoadErrorMessage());
        }
        try (SM9Signature sigCtx = new SM9Signature(true)) {
            sigCtx.update(new byte[]{1, 2, 3});
            sigCtx.reset(false);
        }
    }
}
`;

const legacyJava0110ConsumerSource = `
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9EncKey;
import cn.gmkit.sm9.SM9EncMasterKey;
import cn.gmkit.sm9.SM9KeyPackage;
import cn.gmkit.sm9.Sm9KemEncapsulation;

import java.util.Arrays;

public final class LegacyJava0110Consumer {
    private static final int KEY_LENGTH = 32;

    public static void main(String[] args) {
        // Recompile the shared core calls against 0.11.0 as well.
        LegacyJava0101Consumer.main(args);
        String id = "compat-0.11.0@gmkit.cn";
        try (SM9EncMasterKey master = SM9.generateEncMasterKey();
             SM9EncKey receiver = master.extractKey(id);
             Sm9KemEncapsulation raw = SM9.kemEncapsulate(master, id, KEY_LENGTH);
             Sm9KemEncapsulation compressed = SM9.kemEncapsulate(master, id, KEY_LENGTH, true)) {
            checkKem(receiver, raw, 65);
            checkKem(receiver, compressed, 33);
        }
    }

    private static void checkKem(SM9EncKey receiver, Sm9KemEncapsulation result, int pointLength) {
        byte[] point = result.ciphertextBytes();
        byte[] der = result.ciphertextDer();
        if (point.length != pointLength || !Arrays.equals(der, SM9KeyPackage.toDer(point))
                || !Arrays.equals(point, SM9KeyPackage.fromDer(der))) {
            throw new IllegalStateException("SM9 KEM raw point / DER compatibility broken");
        }
        byte[] expected = result.keyBytes();
        byte[] actual = null;
        try {
            actual = SM9.kemDecapsulate(receiver, point, KEY_LENGTH);
            if (expected.length != KEY_LENGTH || !Arrays.equals(expected, actual)) {
                throw new IllegalStateException("SM9 KEM roundtrip failed");
            }
        } finally {
            Arrays.fill(expected, (byte) 0);
            if (actual != null) Arrays.fill(actual, (byte) 0);
        }
    }
}
`;

async function compileAndRun(sources, mainClass, outputDir, compileCp, runtimeCp) {
  await mkdir(outputDir, { recursive: true });
  execFileSync(javaTool('javac'), [
    '-Xlint:-options', '--release', '8', '-proc:none', '-encoding', 'UTF-8',
    '-cp', compileCp, '-d', outputDir, ...sources,
  ], { stdio: 'inherit' });
  execFileSync(javaTool('java'), [
    '-cp', [outputDir, runtimeCp].join(path.delimiter), mainClass,
  ], { stdio: 'inherit' });
}

async function checkLegacyConsumer(tempRoot, baseline, sources, mainClass, depClasspath, candidateCp) {
  const dir = path.join(tempRoot, baseline);
  await mkdir(dir);
  const jars = [];
  for (const artifactId of ['gmkit', 'gmkit-sm9']) {
    runMaven([
      '-B', '-ntp', '-q',
      'org.apache.maven.plugins:maven-dependency-plugin:3.7.1:copy',
      `-Dartifact=cn.gmkit:${artifactId}:${baseline}:jar`,
      `-DoutputDirectory=${dir}`,
    ]);
    jars.push(path.join(dir, `${artifactId}-${baseline}.jar`));
  }
  // 各版本的二进制与源码验证使用独立输出目录。运行时始终只放候选版本。
  const baselineCp = [...jars, depClasspath].join(path.delimiter);
  await compileAndRun(sources, mainClass, path.join(dir, 'binary'), baselineCp, candidateCp);
  await compileAndRun(sources, mainClass, path.join(dir, 'source'), candidateCp, candidateCp);
  console.log(`[compat-${baseline}-java] PASS: Java 8 binary replacement and source recompilation`);
}

const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkit-java-compat-'));
try {
  // 1) 构建候选 JAR 与依赖 classpath（使用 -Dmdep.appendOutput=true 防止多模块相互覆盖后做去重）
  const cpFile = path.join(tempRoot, 'compile-cp.txt');
  runMaven([
    '-f', javaPom,
    '-B', '-ntp', '-q',
    '-pl', javaModules.join(','),
    '-DskipTests',
    'package',
    'dependency:build-classpath',
    // 禁止 gmkit-message 的同仓依赖混入历史版本编译基线。
    '-DexcludeGroupIds=cn.gmkit',
    `-Dmdep.outputFile=${cpFile}`,
    '-Dmdep.appendOutput=true',
  ]);
  const depClasspath = [...new Set(
    (await readFile(cpFile, 'utf8'))
      .split(/\r?\n/u)
      .flatMap((line) => line.trim().split(path.delimiter))
      .filter(Boolean),
  )].join(path.delimiter);
  for (const dep of depClasspath.split(path.delimiter)) {
    assert.doesNotMatch(path.basename(dep), /^gmkit(?:-sm9|-message)?-.*\.jar$/iu, '编译基线混入项目 JAR');
  }

  const pomText = await readFile(javaPom, 'utf8');
  const version = pomText.match(/<artifactId>gmkit-parent<\/artifactId>\s*<version>([^<]+)<\/version>/)?.[1];
  assert.ok(version, '无法从 packages/java/pom.xml 解析版本号');

  const candidateJars = new Map(javaModules.map(name =>
    [name, path.join(javaRoot, name, 'target', `${name}-${version}.jar`)]));

  // 2) 校验候选生产 JAR：根类严格保持 Java 8 (major=52)，Multi-Release 版本层严格匹配对应字节码版本 (44 + N)
  const inspectDir = path.join(tempRoot, 'inspect-jars');
  for (const [label, jarPath] of candidateJars) {
    const outDir = path.join(inspectDir, label);
    await mkdir(outDir, { recursive: true });
    execFileSync(javaTool('jar'), ['xf', jarPath], { cwd: outDir });
    const manifestText = await readFile(path.join(outDir, 'META-INF', 'MANIFEST.MF'), 'utf8');
    const classFiles = await collectFiles(outDir, '.class');
    assert.ok(classFiles.length > 0, `${label} JAR 未包含任何 .class 文件`);
    let rootClasses = 0;
    let mrClasses = 0;
    for (const cls of classFiles) {
      assert.ok(!cls.includes('Doclet'), `生产 JAR 不得包含 Doclet 工具类: ${cls}`);
      const relPath = path.relative(outDir, cls).replaceAll('\\', '/');
      const buf = await readFile(cls);
      assert.equal(buf.readUInt32BE(0), 0xcafebabe, `非法 class 魔数: ${cls}`);
      const major = buf.readUInt16BE(6);
      const mrMatch = /^META-INF\/versions\/(\d+)\//.exec(relPath);
      if (mrMatch) {
        mrClasses += 1;
        const releaseNum = Number(mrMatch[1]);
        assert.equal(
          major,
          44 + releaseNum,
          `${label} Multi-Release 类字节码版本不匹配（versions/${releaseNum} 期望 major=${44 + releaseNum}，实际=${major}）: ${relPath}`,
        );
      } else {
        rootClasses += 1;
        assert.equal(major, 52, `${label} 根类文件字节码基线漂移（期望 Java 8 major=52，实际=${major}）: ${relPath}`);
      }
    }
    assert.ok(rootClasses > 0, `${label} JAR 缺少 Java 8 根类文件`);
    if (mrClasses > 0) {
      assert.match(manifestText, /^Multi-Release:\s*true\r?$/m, `${label} JAR 含多版本类但 MANIFEST 未声明 Multi-Release: true`);
    }
  }

  // 3) 以各历史版本的 JAR 编译旧客户端，换包运行后再按候选 JAR 重编并运行。
  const coreSource = path.join(tempRoot, 'LegacyJava0101Consumer.java');
  const kemSource = path.join(tempRoot, 'LegacyJava0110Consumer.java');
  await writeFile(coreSource, legacyJavaConsumerSource, 'utf8');
  await writeFile(kemSource, legacyJava0110ConsumerSource, 'utf8');
  const candidateCp = [candidateJars.get('gmkit'), candidateJars.get('gmkit-sm9'), depClasspath].join(path.delimiter);
  await checkLegacyConsumer(tempRoot, '0.10.1', [coreSource], 'LegacyJava0101Consumer', depClasspath, candidateCp);
  await checkLegacyConsumer(tempRoot, '0.11.0', [coreSource, kemSource], 'LegacyJava0110Consumer', depClasspath, candidateCp);

  // 4) 针对打包后 Multi-Release JAR 的现代算法与版本层真实激活验证
  const modernMrProbeSource = `
import cn.gmkit.aead.ChaCha20Poly1305;
import cn.gmkit.hash.Sha3;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.kdf.HkdfHash;
import cn.gmkit.message.GmMessage;
import cn.gmkit.message.Profile;
import cn.gmkit.pqc.ByteKeyPair;
import cn.gmkit.pqc.KemEncapsulation;
import cn.gmkit.pqc.MlDsa;
import cn.gmkit.pqc.MlDsaVariant;
import cn.gmkit.pqc.MlKem;
import cn.gmkit.pqc.MlKemVariant;
import cn.gmkit.pqc.X25519;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9SignKey;
import cn.gmkit.sm9.SM9SignMasterKey;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class PackagedMultiReleaseConsumer {
    private static String tier(String fqcn) throws Exception {
        Class<?> cls = Class.forName(fqcn);
        Method m = cls.getDeclaredMethod("activeBackend");
        m.setAccessible(true);
        return (String) m.invoke(null);
    }

    // Check the runtime lookup against the highest matching entry in the actual dependency JAR.
    private static void checkLayer(String fqcn, int feature) throws Exception {
        Class<?> cls = Class.forName(fqcn);
        String resource = "/" + fqcn.replace('.', '/') + ".class";
        String expected = resource;
        for (int version = feature; version >= 9; --version) {
            String layer = "/META-INF/versions/" + version + resource;
            if (cls.getResource(layer) != null) {
                expected = layer;
                break;
            }
        }
        String actual = cls.getResource(resource).toExternalForm();
        if (!actual.endsWith("!" + expected)) {
            throw new IllegalStateException("Expected " + expected + " on JDK " + feature + ", got " + actual);
        }
        System.out.println("JDK " + feature + " loaded " + expected);
    }

    public static void main(String[] args) throws Exception {
        String spec = System.getProperty("java.specification.version", "1.8");
        if (spec.startsWith("1.")) spec = spec.substring(2);
        int feature = Integer.parseInt(spec.split("\\\\.")[0]);

        String expectedChaCha = feature >= 11 ? "JCA-JDK11" : "BC-JDK8";
        String expectedSha3 = feature >= 25 ? "JCA-JDK25" : (feature >= 21 ? "JCA-JDK21" : "BC-JDK8");
        String expectedHkdf = feature >= 25 ? "JCA-JDK25" : "BC-JDK8";
        String expectedPqc = feature >= 25 ? "JCA-JDK25" : "BC-JDK8";

        if (!expectedChaCha.equals(tier("cn.gmkit.aead.ChaCha20JcaBridge"))) {
            throw new IllegalStateException("Unexpected ChaCha20 tier on JDK " + feature);
        }
        if (!expectedSha3.equals(tier("cn.gmkit.hash.Sha3JcaBridge"))) {
            throw new IllegalStateException("Unexpected Sha3 tier on JDK " + feature);
        }
        if (!expectedHkdf.equals(tier("cn.gmkit.kdf.HkdfJcaBridge"))) {
            throw new IllegalStateException("Unexpected Hkdf tier on JDK " + feature);
        }
        if (!expectedPqc.equals(tier("cn.gmkit.pqc.PqcJcaBridge"))) {
            throw new IllegalStateException("Unexpected Pqc tier on JDK " + feature);
        }

        byte[] msg = "packaged-mr-jar-check".getBytes(StandardCharsets.UTF_8);
        for (Profile profile : Profile.values()) {
            GmMessage parsed = GmMessage.parse(GmMessage.digested(profile, msg, false).encoded());
            if (parsed.profile() != profile || !parsed.verifyDigest(null) || !Arrays.equals(msg, parsed.content())) {
                throw new IllegalStateException("gmkit-message DigestedData failed for " + profile);
            }
        }
        byte[] key = ChaCha20Poly1305.generateKey();
        byte[] nonce = ChaCha20Poly1305.generateNonce();
        if (!Arrays.equals(msg, ChaCha20Poly1305.open(key, nonce, ChaCha20Poly1305.seal(key, nonce, msg)))) {
            throw new IllegalStateException("ChaCha20Poly1305 failed");
        }
        if (Sha3.sha3_256(msg).length != 32 || Sha3.hmacSha3_256(new byte[0], msg).length != 32) {
            throw new IllegalStateException("Sha3 failed");
        }
        if (Hkdf.derive(HkdfHash.SHA256, key, nonce, msg, 48).length != 48) {
            throw new IllegalStateException("Hkdf failed");
        }
        ByteKeyPair xa = X25519.keygen();
        ByteKeyPair xb = X25519.keygen();
        if (!Arrays.equals(X25519.sharedSecret(xa.secretKey(), xb.publicKey()), X25519.sharedSecret(xb.secretKey(), xa.publicKey()))) {
            throw new IllegalStateException("X25519 failed");
        }
        ByteKeyPair kemKp = MlKem.keygen(MlKemVariant.ML_KEM_768);
        KemEncapsulation enc = MlKem.encapsulate(MlKemVariant.ML_KEM_768, kemKp.publicKey());
        if (!Arrays.equals(enc.sharedSecret(), MlKem.decapsulate(MlKemVariant.ML_KEM_768, kemKp.secretKey(), enc.ciphertext()))) {
            throw new IllegalStateException("ML-KEM-768 failed");
        }
        ByteKeyPair dsaKp = MlDsa.keygen(MlDsaVariant.ML_DSA_65);
        byte[] sig = MlDsa.sign(MlDsaVariant.ML_DSA_65, dsaKp.secretKey(), msg);
        if (!MlDsa.verify(MlDsaVariant.ML_DSA_65, dsaKp.publicKey(), msg, sig)) {
            throw new IllegalStateException("ML-DSA-65 failed");
        }
        checkLayer("cn.gmkit.sm9.SM9RuntimeSelector", feature);
        checkLayer("org.bouncycastle.util.Pack", feature);
        checkLayer("org.bouncycastle.math.ec.sm9.SM9Pairing", feature);
        if (!SM9.isAvailable() || !SM9.nativeVersion().contains("Pure-Java") || !SM9.nativeVersion().contains("BC")) {
            throw new IllegalStateException("Expected Java BC backend, got " + SM9.nativeVersion() + " " + SM9.nativeLoadErrorMessage());
        }
        try (SM9SignMasterKey msk = SM9.generateSignMasterKey();
             SM9SignKey sk = msk.extractKey("mr-probe@gmkit.cn")) {
            if (!SM9.verify(msk, "mr-probe@gmkit.cn", msg, SM9.sign(sk, msg))) {
                throw new IllegalStateException("SM9 roundtrip failed");
            }
        }
    }
}
`;
  const mrProbeFile = path.join(tempRoot, 'PackagedMultiReleaseConsumer.java');
  const packagedCp = [...candidateJars.values(), depClasspath].join(path.delimiter);
  await writeFile(mrProbeFile, modernMrProbeSource, 'utf8');
  await compileAndRun([mrProbeFile], 'PackagedMultiReleaseConsumer', path.join(tempRoot, 'mr'), packagedCp, packagedCp);
  console.log('[compat-java] PASS: Java 8 classfile baseline (major=52) and Multi-Release JAR runtime layers');
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
