import {
  digest as digestFunc,
  digestBytes as digestBytesFunc,
  hmac as hmacFunc,
  hmacBytes as hmacBytesFunc,
  SM3HashState,
  type SM3Options,
} from './index';
import { bytesToBase64, bytesToHex } from '../../core/utils';
import { OutputFormat, type OutputFormatType } from '../../types/constants';

/**
 * SM3 哈希算法的面向对象封装
 * 
 * SM3 是中国国家密码管理局发布的密码杂凑算法，
 * 输出长度为 256 位（32 字节）。
 * 
 * 支持两种使用方式：
 * 1. 静态方法：一次性计算哈希
 * 2. 实例方法：增量哈希（适合大数据量分块处理）
 * 
 * @example
 * ```typescript
 * // 静态方法
 * const hash = SM3.digest('abc');
 * 
 * // 增量哈希
 * const sm3 = new SM3();
 * sm3.update('a').update('bc');
 * const result = sm3.digest();
 * ```
 */
export class SM3 {
  /** 完整分组会立即压缩，内部最多缓存 63 字节尾块。 */
  private state = new SM3HashState();
  /** 输出格式（hex 或 base64） */
  private outputFormat: OutputFormatType = OutputFormat.HEX;

  /**
   * 创建 SM3 实例
   * @param outputFormat - 输出格式（默认 hex）
   */
  constructor(outputFormat?: OutputFormatType) {
    if (outputFormat) {
      this.setOutputFormat(outputFormat);
    }
  }

  /**
   * 计算 SM3 哈希摘要（静态方法）
   * @param data - 要哈希的数据
   * @param options - 哈希选项
   * @returns 哈希摘要（默认返回十六进制字符串）
   * @throws 输入类型或输出格式无效时抛出错误
   */
  static digest(data: string | Uint8Array, options?: SM3Options): string {
    return digestFunc(data, options);
  }

  /**
   * 计算 SM3 哈希摘要并返回原始 32 字节输出（静态方法）
   * @param data - 要哈希的数据
   * @returns 32 字节 SM3 摘要
   * @throws 输入类型无效时抛出错误
   */
  static digestBytes(data: string | Uint8Array): Uint8Array {
    return digestBytesFunc(data);
  }

  /**
   * 计算 SM3-HMAC（静态方法）
   * @param key - HMAC 密钥
   * @param data - 要认证的数据
   * @param options - 哈希选项
   * @returns HMAC 值（默认返回十六进制字符串）
   * @throws key、消息类型或输出格式无效时抛出错误
   */
  static hmac(key: string | Uint8Array, data: string | Uint8Array, options?: SM3Options): string {
    return hmacFunc(key, data, options);
  }

  /**
   * 计算 SM3-HMAC 并返回原始 32 字节输出（静态方法）
   * @param key - HMAC 密钥
   * @param data - 要认证的数据
   * @returns 32 字节 HMAC-SM3 输出
   * @throws key 或消息类型无效时抛出错误
   */
  static hmacBytes(key: string | Uint8Array, data: string | Uint8Array): Uint8Array {
    return hmacBytesFunc(key, data);
  }

  /**
   * 更新哈希状态（增量哈希）
   * @param data - 要追加的数据
   * @returns 当前实例（便于链式调用）
   */
  update(data: string | Uint8Array): this {
    this.state.update(data);
    return this;
  }

  /**
   * 完成哈希计算并返回摘要
   * 注意：调用此方法后会清空内部状态
   * @param options - 哈希选项（可覆盖实例的输出格式）
   * @returns 哈希摘要
   * @throws 输出格式无效时抛出错误；失败时当前增量状态不会被重置
   */
  digest(options?: SM3Options): string {
    const outputFormat = options?.outputFormat || this.outputFormat;
    assertOutputFormat(outputFormat);
    const hash = this.state.digestBytes();
    this.state.reset();
    return outputFormat === OutputFormat.BASE64 ? bytesToBase64(hash) : bytesToHex(hash);
  }

  /**
   * 完成哈希计算并返回 32 字节原始摘要（调用后自动重置内部状态以供复用）。
   * @returns 32 字节 SM3 摘要
   * @throws 内部增量状态异常时抛出错误
   */
  digestBytes(): Uint8Array {
    const hash = this.state.digestBytes();
    this.state.reset();
    return hash;
  }

  /**
   * 重置哈希器状态
   * @returns 当前实例（便于链式调用）
   */
  reset(): this {
    this.state.reset();
    return this;
  }

  /**
   * 设置输出格式
   * @param format - 输出格式
   */
  setOutputFormat(format: OutputFormatType): void {
    assertOutputFormat(format);
    this.outputFormat = format;
  }

  /**
   * 获取当前输出格式
   * @returns 当前实例使用的 `hex` 或 `base64`
   */
  getOutputFormat(): OutputFormatType {
    return this.outputFormat;
  }
}

function assertOutputFormat(format: OutputFormatType): void {
  if (format !== OutputFormat.HEX && format !== OutputFormat.BASE64) {
    throw new Error('Invalid output format: must be hex or base64');
  }
}
