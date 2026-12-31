#!/usr/bin/env node

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
        if (SM9.isAvailable()) {
            try (SM9Signature sigCtx = new SM9Signature(true)) {
                sigCtx.update(new byte[]{1, 2, 3});
                sigCtx.reset(false);
            }
        }
    }
}
`;

const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkit-java-compat-0101-'));
try {
  // 1) 构建候选 JAR 与依赖 classpath
  const cpFile = path.join(tempRoot, 'compile-cp.txt');
  runMaven([
    '-f', javaPom,
    '-B', '-ntp', '-q',
    '-pl', 'gmkit,gmkit-sm9',
    '-DskipTests',
    'package',
    'dependency:build-classpath',
    `-Dmdep.outputFile=${cpFile}`,
  ]);
  const depClasspath = (await readFile(cpFile, 'utf8')).trim();

  const pomText = await readFile(javaPom, 'utf8');
  const version = pomText.match(/<artifactId>gmkit-parent<\/artifactId>\s*<version>([^<]+)<\/version>/)?.[1];
  assert.ok(version, '无法从 packages/java/pom.xml 解析版本号');

  const candidateCoreJar = path.join(javaRoot, 'gmkit', 'target', `gmkit-${version}.jar`);
  const candidateSm9Jar = path.join(javaRoot, 'gmkit-sm9', 'target', `gmkit-sm9-${version}.jar`);

  // 2) 校验候选生产 JAR：根类严格保持 Java 8 (major=52)，Multi-Release 版本层严格匹配对应字节码版本 (44 + N)
  const inspectDir = path.join(tempRoot, 'inspect-jars');
  for (const [label, jarPath] of [['gmkit', candidateCoreJar], ['gmkit-sm9', candidateSm9Jar]]) {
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

  // 3) 直接拉取 Maven Central 已发布的 cn.gmkit:gmkit:0.10.1 与 cn.gmkit:gmkit-sm9:0.10.1 制品作为不可变编译基线
  const centralDir = path.join(tempRoot, 'central-0.10.1');
  await mkdir(centralDir, { recursive: true });
  for (const artifactId of ['gmkit', 'gmkit-sm9']) {
    runMaven([
      '-B', '-ntp', '-q',
      'org.apache.maven.plugins:maven-dependency-plugin:3.7.1:copy',
      `-Dartifact=cn.gmkit:${artifactId}:0.10.1:jar`,
      `-DoutputDirectory=${centralDir}`,
    ]);
  }
  const baselineCoreJar = path.join(centralDir, 'gmkit-0.10.1.jar');
  const baselineSm9Jar = path.join(centralDir, 'gmkit-sm9-0.10.1.jar');

  // 4) 二进制兼容：客户端仅针对 Central 0.10.1 官方 JAR 编译，不重新编译而直接替换候选 JAR 运行
  const consumerSrcDir = path.join(tempRoot, 'consumer-src');
  const binaryClassesDir = path.join(tempRoot, 'consumer-binary-classes');
  const sourceClassesDir = path.join(tempRoot, 'consumer-source-classes');
  await mkdir(consumerSrcDir, { recursive: true });
  await mkdir(binaryClassesDir, { recursive: true });
  await mkdir(sourceClassesDir, { recursive: true });

  const consumerFile = path.join(consumerSrcDir, 'LegacyJava0101Consumer.java');
  await writeFile(consumerFile, legacyJavaConsumerSource, 'utf8');

  execFileSync(javaTool('javac'), [
    '-Xlint:-options',
    '-source', '1.8',
    '-target', '1.8',
    '-encoding', 'UTF-8',
    '-cp', [baselineCoreJar, baselineSm9Jar, depClasspath].join(path.delimiter),
    '-d', binaryClassesDir,
    consumerFile,
  ], { stdio: 'inherit' });

  const candidateRuntimeCp = [candidateCoreJar, candidateSm9Jar, depClasspath].join(path.delimiter);
  execFileSync(javaTool('java'), [
    '-cp', [binaryClassesDir, candidateRuntimeCp].join(path.delimiter),
    'LegacyJava0101Consumer',
  ], { stdio: 'inherit' });

  // 5) 源码兼容：同一旧客户端直接针对候选 JAR 重新按 Java 8 编译并运行
  execFileSync(javaTool('javac'), [
    '-Xlint:-options',
    '-source', '1.8',
    '-target', '1.8',
    '-encoding', 'UTF-8',
    '-cp', candidateRuntimeCp,
    '-d', sourceClassesDir,
    consumerFile,
  ], { stdio: 'inherit' });

  execFileSync(javaTool('java'), [
    '-cp', [sourceClassesDir, candidateRuntimeCp].join(path.delimiter),
    'LegacyJava0101Consumer',
  ], { stdio: 'inherit' });

  console.log(
    '[compat-0.10.1-java] PASS: Java 8 classfile baseline (major=52), 0.10.1 binary drop-in replacement, and source recompilation verified',
  );
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
