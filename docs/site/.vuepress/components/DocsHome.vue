<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue';
import { RouteLink } from 'vuepress/client';
import { packages } from '../../catalog/packages.json';
import DocIcon from './DocIcon.vue';

const tsPackage = packages.find(pkg => pkg.id === 'typescript')!;
const javaPackage = packages.find(pkg => pkg.id === 'java')!;
const tsVersion = tsPackage.version;
const javaVersion = javaPackage.version;

const installers = [
  { name: 'npm', code: 'npm install gmkitx@' + tsVersion },
  { name: 'pnpm', code: 'pnpm add gmkitx@' + tsVersion },
  { name: 'yarn', code: 'yarn add gmkitx@' + tsVersion },
  { name: 'Maven', java: true, code: `<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit</artifactId>
  <version>${javaVersion}</version>
</dependency>` },
  { name: 'Gradle', java: true, code: `implementation("cn.gmkit:gmkit:${javaVersion}")` },
];

const current = ref(installers[0]);
const feedback = ref('');
const snippet = ref<HTMLElement>();
let timer: ReturnType<typeof setTimeout>;
async function copy() {
  clearTimeout(timer);
  const item = current.value;
  try {
    await navigator.clipboard.writeText(item.code);
    if (item === current.value) feedback.value = '已复制';
  } catch {
    if (item !== current.value || !snippet.value) return;
    window.getSelection()?.selectAllChildren(snippet.value);
    feedback.value = '请手动复制';
  }
  timer = setTimeout(() => { feedback.value = ''; }, 2200);
}
onUnmounted(() => clearTimeout(timer));

const categories = ['全部', '国密', '现代密码', '后量子', '工具与集成'];
const selected = ref('全部');
const features = [
  { name: 'SM2 公钥密码', desc: '密钥生成、签名验签、加解密和密钥交换。', icon: 'key', group: '国密', guide: 'SM2', ts: 'sm2', java: 'sm2' },
  { name: 'SM3 消息摘要', desc: '计算消息摘要，支持流式哈希和 HMAC。', icon: 'hash', group: '国密', guide: 'SM3', ts: 'sm3', java: 'sm3' },
  { name: 'SM4 分组密码', desc: '支持 GCM、CCM、CBC 等七种模式。', icon: 'lock', group: '国密', guide: 'SM4', ts: 'sm4', java: 'sm4' },
  { name: 'ZUC 序列密码', desc: '生成密钥流，支持 128-EEA3 加密和 128-EIA3 完整性校验。', icon: 'wave', group: '国密', guide: 'ZUC', ts: 'zuc', java: 'zuc' },
  { name: 'SM9 标识密码', desc: '标识签名、IBE 加密、密钥封装和密钥交换，使用 Java 独立包 gmkit-sm9。', icon: 'fingerprint', group: '国密', guide: 'SM9', java: 'sm9' },
  { name: 'AEAD 认证加密', desc: '同时保护机密性与完整性，支持 AES-GCM 和 (X)ChaCha20-Poly1305。', icon: 'shield', group: '现代密码', guide: 'AEAD', ts: 'aead', java: 'aead' },
  { name: 'SHA 哈希算法', desc: 'SHA-2、SHA-3 与 SHAKE。TypeScript 的 SHA-3 和 SHAKE 位于 KDF 模块。', icon: 'binary', group: '现代密码', guide: 'SHA', ts: 'sha', java: 'hash' },
  { name: 'KDF 密钥派生', desc: '使用 HKDF 派生子密钥，或通过 PBKDF2、Argon2id 从口令派生密钥。', icon: 'tree', group: '现代密码', guide: 'KDF', ts: 'kdf', java: 'kdf' },
  { name: '后量子密码', desc: 'ML-KEM-768/1024 密钥封装与 ML-DSA-65/87 数字签名。', icon: 'atom', group: '后量子', guide: 'PQC-HYBRID', ts: 'pqc', java: 'pqc' },
  { name: 'GMH1 混合加密', desc: '将 SM2 或 X25519 与 ML-KEM 结合，用四种套件跨语言加解密。', icon: 'layers', group: '后量子', path: '/algorithms/PQC-HYBRID.html#gmh1-混合加密信封与防篡改绑定', ts: 'hybrid', java: 'hybrid' },
  { name: '编码与随机数', desc: '字节与 UTF-8、Hex、Base64 互转，检查运行环境与安全随机源。', icon: 'code', group: '工具与集成', path: '/api/common.html', ts: 'common', java: 'core' },
  { name: 'SM2 + SM4 集成', desc: '在 Java 内存中使用 SM2 保护 SM4 会话密钥，配合 SM4 加密业务数据。', icon: 'box', group: '工具与集成', path: '/manual/java/hybrid.html', java: 'integration' },
];
const filtered = computed(() => features.filter(f => selected.value === '全部' || f.group === selected.value));
</script>

<template>
  <div class="gm-overview">
    <section class="gm-intro">
      <div>
        <h1><span>GMKit</span> 开发文档</h1>
        <p>面向 Java 和 TypeScript 的密码工具库。<br />支持国密算法、现代密码与后量子混合加密。</p>
        <div class="gm-cta">
          <RouteLink to="/guide/">快速入门 <DocIcon name="right" /></RouteLink>
          <RouteLink to="/api/"><DocIcon name="book" /> API 参考</RouteLink>
        </div>
      </div>
      <img class="gm-chip" src="/cipher-chip.svg" width="520" height="280" alt="" />
    </section>

    <section id="快速安装与运行时基线" class="gm-install">
      <div class="gm-heading">
        <h2>快速安装</h2>
        <RouteLink :to="current.java ? '/guide/java.html' : '/guide/typescript.html'">
          {{ current.java ? 'Java' : 'TypeScript' }} 接入指南 <DocIcon name="right" />
        </RouteLink>
      </div>
      <div class="gm-install-box" :id="'当前发布制品-v' + tsVersion.replaceAll('.', '-')">
        <div class="gm-packages" role="group" aria-label="选择包管理器">
          <button v-for="item in installers" :key="item.name" type="button"
            :aria-pressed="current.name === item.name" @click="current = item; feedback = ''">
            {{ item.name }}
          </button>
          <span>{{ current.java ? 'Java 8+' : 'Node.js 18+ / 浏览器' }}</span>
        </div>
        <div class="gm-command">
          <span v-if="!current.java" aria-hidden="true">$</span>
          <code ref="snippet">{{ current.code }}</code>
          <button type="button" class="gm-copy" @click="copy" title="复制安装代码" aria-label="复制安装代码">
            <span role="status">{{ feedback }}</span>
            <DocIcon :name="feedback === '已复制' ? 'check' : 'copy'" />
          </button>
        </div>
      </div>
      <p v-if="(current.java ? javaPackage : tsPackage).status === 'candidate'">
        安装示例对应本页版本。若公共仓库尚无此版本，请使用已发布版本或从同版源码构建。
      </p>
      <p v-if="current.java">如需 SM9，请另加 <RouteLink to="/guide/java.html#sm9-依赖按需添加">gmkit-sm9 依赖</RouteLink>。</p>
    </section>

    <section id="架构与算法能力矩阵">
      <div class="gm-heading">
        <h2>算法与功能</h2>
        <div class="gm-filters" role="group" aria-label="按功能分类筛选">
          <button type="button" v-for="name in categories" :key="name" :aria-pressed="selected === name"
            @click="selected = name">{{ name }}</button>
        </div>
      </div>
      <div class="gm-features">
        <article v-for="feature in filtered" :key="feature.name">
          <h3>
            <span class="gm-feature-icon" :class="'gm-i-' + feature.icon"><DocIcon :name="feature.icon" /></span>
            <RouteLink :to="feature.path ?? '/algorithms/' + feature.guide + '.html'">
              {{ feature.name }} <DocIcon name="right" />
            </RouteLink>
          </h3>
          <p>{{ feature.desc }}</p>
          <div class="gm-apis">
            <RouteLink v-if="feature.ts" :to="'/manual/typescript/api/' + feature.ts + '.html'"
              :aria-label="feature.name + ' TypeScript API'">TypeScript</RouteLink>
            <RouteLink :to="'/manual/java/api/' + feature.java + '.html'" :aria-label="feature.name + ' Java API'">Java</RouteLink>
          </div>
        </article>
      </div>
    </section>

    <section id="核心接入路径">
      <div class="gm-heading">
        <h2>接入与验证</h2>
        <RouteLink to="/integrations/">集成示例 <DocIcon name="right" /></RouteLink>
      </div>
      <div class="gm-resources" id="专题查阅导航">
        <RouteLink to="/guide/about-guomi.html"><DocIcon name="book" />算法选择与协议设计</RouteLink>
        <RouteLink to="/manual/interoperability.html"><DocIcon name="swap" />Java 与 TypeScript 互通</RouteLink>
        <RouteLink to="/standards/interop-vectors.html"><DocIcon name="checklist" />70 组互操作测试向量</RouteLink>
        <RouteLink to="/manual/migration.html"><DocIcon name="box" />旧系统迁移</RouteLink>
        <RouteLink to="/guide/security.html"><DocIcon name="shield" />安全边界</RouteLink>
        <RouteLink to="/guide/troubleshooting.html"><DocIcon name="code" />常见问题排查</RouteLink>
      </div>
    </section>
  </div>
</template>

<style lang="scss" src="../styles/home.scss"></style>
