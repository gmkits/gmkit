import Parser from 'web-tree-sitter';
import treeSitterBashWasmUrl from 'tree-sitter-bash/tree-sitter-bash.wasm?url';
import treeSitterWasmUrl from 'web-tree-sitter/tree-sitter.wasm?url';

let readyParser: Parser | null = null;
let parserPromise: Promise<Parser> | null = null;

function resolveNodeWasmPath(assetUrl: string): string {
  return assetUrl.replace(/^\/@fs(?=\/|[A-Za-z]:)/, '');
}

export async function fetchVerifiedWasmBytes(url: string, fetchImpl: typeof fetch = fetch): Promise<Uint8Array> {
  let response: Response;
  try {
    response = await fetchImpl(url);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`加载 cURL 解析器 Wasm 资源失败（${url}）：${reason}`);
  }
  if (!response.ok) {
    throw new Error(`加载 cURL 解析器 Wasm 资源失败（${url}）：HTTP ${response.status}`);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (
    bytes.byteLength < 4 ||
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d
  ) {
    throw new Error(`加载 cURL 解析器 Wasm 资源失败（${url}）：响应不是有效的 WebAssembly 二进制`);
  }
  return bytes;
}

export async function ensureCurlBashParser(): Promise<Parser> {
  if (readyParser) {
    return readyParser;
  }
  if (!parserPromise) {
    parserPromise = (async () => {
      const isBrowser = typeof window !== 'undefined' && typeof window.document !== 'undefined' && typeof fetch === 'function';
      let bashLanguage: Parser.Language;
      if (isBrowser) {
        const [runtimeBytes, bashBytes] = await Promise.all([
          fetchVerifiedWasmBytes(treeSitterWasmUrl),
          fetchVerifiedWasmBytes(treeSitterBashWasmUrl),
        ]);
        await Parser.init({
          wasmBinary: runtimeBytes,
          locateFile() {
            return treeSitterWasmUrl;
          },
        });
        bashLanguage = await Parser.Language.load(bashBytes);
      } else {
        const runtimeWasm = resolveNodeWasmPath(treeSitterWasmUrl);
        const bashWasm = resolveNodeWasmPath(treeSitterBashWasmUrl);
        await Parser.init({
          locateFile() {
            return runtimeWasm;
          },
        });
        bashLanguage = await Parser.Language.load(bashWasm);
      }
      const instance = new Parser();
      instance.setLanguage(bashLanguage);
      readyParser = instance;
      return instance;
    })().catch((error) => {
      parserPromise = null;
      throw error;
    });
  }
  return parserPromise;
}

const parserProxy = {
  parse(...args: Parameters<Parser['parse']>): ReturnType<Parser['parse']> {
    if (!readyParser) {
      throw new Error('cURL Bash Wasm 解析器尚未初始化');
    }
    return readyParser.parse(...args);
  },
} as unknown as Parser;

export default parserProxy;
export type { Parser };
