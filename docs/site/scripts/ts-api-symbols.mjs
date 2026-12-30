import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const IGNORED_STATIC_CLASS_PROPS = new Set([
  'prototype',
  'length',
  'name',
  'arguments',
  'caller',
  'apply',
  'bind',
  'call',
  'toString',
]);

function hasNonPublicModifier(symbol) {
  const declarations = symbol.getDeclarations() ?? [];
  if (declarations.length === 0) return false;
  return declarations.every((decl) => {
    const flags = ts.getCombinedModifierFlags(decl);
    return Boolean(flags & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected));
  });
}

function isDeprecatedSymbol(symbol, targetSymbol, checker) {
  const ownTags = symbol.getJsDocTags(checker) ?? [];
  const targetTags = targetSymbol && targetSymbol !== symbol
    ? (targetSymbol.getJsDocTags(checker) ?? [])
    : [];
  return [...ownTags, ...targetTags].some((tag) => tag.name === 'deprecated');
}

function classifySymbol(symbol, targetSymbol, type, checker) {
  const flags = targetSymbol.flags;
  if (flags & ts.SymbolFlags.Class) return 'class';
  if (flags & ts.SymbolFlags.RegularEnum || flags & ts.SymbolFlags.ConstEnum) return 'enum';
  if (flags & ts.SymbolFlags.Function) return 'function';
  if (flags & ts.SymbolFlags.ValueModule || flags & ts.SymbolFlags.NamespaceModule) return 'namespace';

  const ownTags = symbol.getJsDocTags(checker) ?? [];
  const targetTags = targetSymbol.getJsDocTags(checker) ?? [];
  if ([...ownTags, ...targetTags].some((tag) => tag.name === 'namespace')) {
    return 'namespace';
  }

  if (type.getCallSignatures().length > 0 && !(flags & ts.SymbolFlags.Interface)) {
    return 'function';
  }
  if (flags & ts.SymbolFlags.Interface) return 'interface';
  if (flags & ts.SymbolFlags.TypeAlias) return 'type';
  return 'variable';
}

function formatSignatures(signatures, checker, enclosingDeclaration) {
  return signatures.map((sig) =>
    checker.signatureToString(
      sig,
      enclosingDeclaration,
      ts.TypeFormatFlags.WriteArrowStyleSignature | ts.TypeFormatFlags.NoTruncation,
    ));
}

function extractContainerMembers(parentName, parentKind, targetSymbol, valueType, checker, anchorNode) {
  const members = [];

  if (parentKind === 'class') {
    const ctorSigs = valueType.getConstructSignatures();
    members.push({
      name: 'constructor',
      qualifiedName: `${parentName}.constructor`,
      kind: 'constructor',
      isDeprecated: false,
      overloadCount: Math.max(1, ctorSigs.length),
      signatures: formatSignatures(ctorSigs, checker, anchorNode),
    });

    for (const prop of valueType.getProperties()) {
      if (IGNORED_STATIC_CLASS_PROPS.has(prop.name) || prop.name.startsWith('__@')) continue;
      if (hasNonPublicModifier(prop)) continue;
      const propType = checker.getTypeOfSymbolAtLocation(prop, prop.valueDeclaration ?? anchorNode);
      const callSigs = propType.getCallSignatures();
      members.push({
        name: prop.name,
        qualifiedName: `${parentName}.${prop.name}`,
        kind: callSigs.length > 0 ? 'method' : 'property',
        isDeprecated: isDeprecatedSymbol(prop, prop, checker),
        overloadCount: callSigs.length,
        signatures: formatSignatures(callSigs, checker, anchorNode),
      });
    }

    const instanceType = checker.getDeclaredTypeOfSymbol(targetSymbol);
    for (const prop of instanceType.getProperties()) {
      if (prop.name.startsWith('__@') || hasNonPublicModifier(prop)) continue;
      const propType = checker.getTypeOfSymbolAtLocation(prop, prop.valueDeclaration ?? anchorNode);
      const callSigs = propType.getCallSignatures();
      const isAccessor = Boolean(prop.flags & (ts.SymbolFlags.GetAccessor | ts.SymbolFlags.SetAccessor));
      members.push({
        name: prop.name,
        qualifiedName: `${parentName}.${prop.name}`,
        kind: isAccessor ? 'accessor' : (callSigs.length > 0 ? 'method' : 'property'),
        isDeprecated: isDeprecatedSymbol(prop, prop, checker),
        overloadCount: callSigs.length,
        signatures: formatSignatures(callSigs, checker, anchorNode),
      });
    }
  } else if (parentKind === 'namespace' || parentKind === 'interface') {
    const containerType = parentKind === 'interface'
      ? checker.getDeclaredTypeOfSymbol(targetSymbol)
      : valueType;
    for (const prop of containerType.getProperties()) {
      if (prop.name.startsWith('__@') || hasNonPublicModifier(prop)) continue;
      const resolvedProp = (prop.flags & ts.SymbolFlags.Alias) ? checker.getAliasedSymbol(prop) : prop;
      const propType = checker.getTypeOfSymbolAtLocation(prop, prop.valueDeclaration ?? anchorNode);
      const callSigs = propType.getCallSignatures();
      const isClassRef = Boolean(resolvedProp.flags & ts.SymbolFlags.Class) || propType.getConstructSignatures().length > 0;
      members.push({
        name: prop.name,
        qualifiedName: `${parentName}.${prop.name}`,
        kind: isClassRef ? 'class-ref' : (callSigs.length > 0 ? 'function' : 'property'),
        isDeprecated: isDeprecatedSymbol(prop, resolvedProp, checker),
        overloadCount: isClassRef ? 0 : callSigs.length,
        signatures: isClassRef ? [] : formatSignatures(callSigs, checker, anchorNode),
      });
    }
  } else if (parentKind === 'enum') {
    const exportsTable = targetSymbol.exports;
    if (exportsTable) {
      exportsTable.forEach((enumMember) => {
        if (enumMember.name.startsWith('__')) return;
        members.push({
          name: enumMember.name,
          qualifiedName: `${parentName}.${enumMember.name}`,
          kind: 'enum-member',
          isDeprecated: isDeprecatedSymbol(enumMember, enumMember, checker),
          overloadCount: 0,
          signatures: [],
        });
      });
    }
  }

  // 同名静态与实例成员按 kind 区分；使用标准码点序保证跨平台/Locale 一致性
  return members.sort((a, b) =>
    (a.qualifiedName < b.qualifiedName ? -1 : a.qualifiedName > b.qualifiedName ? 1 : 0)
    || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
}

export function analyzeTypeScriptPublicApi(entryPoint, tsconfigPath) {
  const resolvedEntry = path.resolve(entryPoint);
  let compilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    skipLibCheck: true,
  };

  if (tsconfigPath && fs.existsSync(tsconfigPath)) {
    const configFile = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    if (configFile.error) {
      throw new Error(ts.flattenDiagnosticMessageText(configFile.error.messageText, '\n'));
    }
    const parsed = ts.parseJsonConfigFileContent(
      configFile.config,
      ts.sys,
      path.dirname(path.resolve(tsconfigPath)),
    );
    compilerOptions = { ...parsed.options, noEmit: true };
  }

  const program = ts.createProgram([resolvedEntry], compilerOptions);
  const sourceFile = program.getSourceFile(resolvedEntry);
  if (!sourceFile) {
    throw new Error(`TypeScript Compiler API 无法加载入口文件: ${resolvedEntry}`);
  }
  const checker = program.getTypeChecker();
  const moduleSymbol = checker.getSymbolAtLocation(sourceFile);
  if (!moduleSymbol) {
    throw new Error(`入口文件不是有效的 ES 模块: ${resolvedEntry}`);
  }

  const exportedSymbols = checker.getExportsOfModule(moduleSymbol);
  let hasDefaultExport = false;
  const symbols = [];
  const flatMembers = [];

  for (const sym of exportedSymbols) {
    if (sym.name === 'default') {
      hasDefaultExport = true;
      continue;
    }
    const isAlias = Boolean(sym.flags & ts.SymbolFlags.Alias);
    const target = isAlias ? checker.getAliasedSymbol(sym) : sym;
    const anchor = sym.valueDeclaration ?? sym.declarations?.[0] ?? target.valueDeclaration ?? target.declarations?.[0] ?? sourceFile;
    const valueType = (target.flags & (ts.SymbolFlags.Value | ts.SymbolFlags.Function | ts.SymbolFlags.Class | ts.SymbolFlags.Variable | ts.SymbolFlags.Enum))
      ? checker.getTypeOfSymbolAtLocation(target, anchor)
      : checker.getDeclaredTypeOfSymbol(target);

    const kind = classifySymbol(sym, target, valueType, checker);
    const callSignatures = kind === 'function' ? valueType.getCallSignatures() : [];
    const signatures = formatSignatures(callSignatures, checker, anchor);
    const isDeprecated = isDeprecatedSymbol(sym, target, checker);
    const members = extractContainerMembers(sym.name, kind, target, valueType, checker, anchor);

    const descriptor = {
      name: sym.name,
      qualifiedName: sym.name,
      kind,
      isAlias,
      isDeprecated,
      overloadCount: callSignatures.length,
      signatures,
      members,
    };
    symbols.push(descriptor);
    flatMembers.push({
      qualifiedName: descriptor.qualifiedName,
      name: descriptor.name,
      kind: descriptor.kind,
      isAlias: descriptor.isAlias,
      isDeprecated: descriptor.isDeprecated,
      overloadCount: descriptor.overloadCount,
      signatures: descriptor.signatures,
    });
    for (const child of members) {
      flatMembers.push(child);
    }
  }

  symbols.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  flatMembers.sort((a, b) =>
    (a.qualifiedName < b.qualifiedName ? -1 : a.qualifiedName > b.qualifiedName ? 1 : 0)
    || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));

  const rootExportNames = symbols.map((s) => s.name);
  const callableOverloads = flatMembers.reduce((sum, item) => sum + item.overloadCount, 0);
  const deprecatedExports = symbols.filter((s) => s.isDeprecated).map((s) => s.name);

  return {
    entryPoint: resolvedEntry,
    hasDefaultExport,
    rootExportNames,
    symbols,
    members: flatMembers,
    summary: {
      typescriptRootExports: rootExportNames.length,
      typescriptPublicMembers: flatMembers.length,
      typescriptCallableOverloads: callableOverloads,
      typescriptDeprecatedExports: deprecatedExports.length,
    },
  };
}

function reflectionSignatures(reflection) {
  if (!reflection) return [];
  if (Array.isArray(reflection.signatures)) return reflection.signatures;
  if (Array.isArray(reflection.type?.declaration?.signatures)) return reflection.type.declaration.signatures;
  return [];
}

function reflectionChildren(reflection) {
  if (!reflection) return [];
  if (Array.isArray(reflection.children)) return reflection.children;
  if (Array.isArray(reflection.type?.declaration?.children)) return reflection.type.declaration.children;
  return [];
}

function indexReflectionsById(node, map = new Map()) {
  if (!node || typeof node !== 'object') return map;
  if (typeof node.id === 'number') map.set(node.id, node);
  if (Array.isArray(node.children)) {
    for (const child of node.children) indexReflectionsById(child, map);
  }
  if (node.type?.declaration) indexReflectionsById(node.type.declaration, map);
  return map;
}

function resolveReflection(reflection, byId) {
  let current = reflection;
  const visited = new Set();
  while (current?.variant === 'reference' && typeof current.target === 'number' && !visited.has(current.target)) {
    visited.add(current.target);
    const resolved = byId.get(current.target);
    if (!resolved) break;
    current = resolved;
  }
  return current;
}

export function verifyTypeDocAgainstCompilerSymbols({
  compilerReport,
  typeDocReflection,
  manualCoverage,
  manualPages,
}) {
  const failures = [];
  const byId = indexReflectionsById(typeDocReflection);
  const tdTopMap = new Map();
  for (const child of typeDocReflection?.children ?? []) {
    if (child.name !== 'default') tdTopMap.set(child.name, resolveReflection(child, byId));
  }

  for (const sym of compilerReport.symbols) {
    const tdSymbol = tdTopMap.get(sym.name);
    if (!tdSymbol) {
      failures.push(`TypeDoc 缺少编译器公开导出: ${sym.name} (${sym.kind}${sym.isDeprecated ? ', deprecated' : ''})`);
      continue;
    }

    if (sym.kind === 'function' && sym.overloadCount > 0) {
      const tdSigs = reflectionSignatures(tdSymbol);
      if (tdSigs.length !== sym.overloadCount) {
        failures.push(
          `TypeDoc 函数重载签名数量不一致: ${sym.name} (compiler=${sym.overloadCount}, typedoc=${tdSigs.length})`,
        );
      }
    }

    if (['class', 'namespace', 'interface', 'enum'].includes(sym.kind)) {
      const tdChildren = reflectionChildren(tdSymbol).map((c) => resolveReflection(c, byId));
      for (const member of sym.members) {
        const matchingTdMembers = tdChildren.filter((c) => c.name === member.name);
        if (matchingTdMembers.length === 0) {
          failures.push(`TypeDoc 缺少容器公共成员: ${member.qualifiedName} (${member.kind})`);
          continue;
        }
        if (['constructor', 'method', 'function'].includes(member.kind) && member.overloadCount > 0) {
          // 合并静态/实例同名或单一成员的签名列表计数（如 SM3.digest 静态 + 实例）
          const sameNameCompilerOverloads = sym.members
            .filter((m) => m.name === member.name && ['constructor', 'method', 'function'].includes(m.kind))
            .reduce((acc, m) => acc + m.overloadCount, 0);
          const sameNameTdOverloads = matchingTdMembers
            .reduce((acc, tdChild) => acc + reflectionSignatures(tdChild).length, 0);
          if (sameNameTdOverloads !== sameNameCompilerOverloads) {
            const msg = `TypeDoc 成员重载签名数量不一致: ${member.qualifiedName} (compiler=${sameNameCompilerOverloads}, typedoc=${sameNameTdOverloads})`;
            if (!failures.includes(msg)) failures.push(msg);
          }
        }
      }
    }
  }

  for (const tdName of tdTopMap.keys()) {
    if (!compilerReport.rootExportNames.includes(tdName)) {
      failures.push(`TypeDoc 包含编译器入口未导出的符号: ${tdName}`);
    }
  }

  if (manualCoverage && manualPages) {
    const symbolToPage = new Map();
    for (const [relativePage, symbols] of Object.entries(manualCoverage.typescript ?? {})) {
      for (const name of symbols) symbolToPage.set(name, relativePage);
    }

    for (const sym of compilerReport.symbols) {
      const assignedPage = symbolToPage.get(sym.name);
      if (!assignedPage) {
        failures.push(`api/manual-coverage.json 缺少 TypeScript 公开导出映射: ${sym.name}`);
        continue;
      }
      const rootContent = manualPages.get(assignedPage) ?? '';
      if (!new RegExp(`\\b${sym.name.replaceAll('$', '\\$')}\\b`).test(rootContent)) {
        failures.push(`${assignedPage} 未说明 TypeScript 公开导出: ${sym.name}`);
      }

      const memberPage = manualCoverage.typescriptNamespacePages?.[sym.name] ?? assignedPage;
      const memberContent = manualPages.get(memberPage) ?? '';
      if (!memberContent) continue;
      for (const member of sym.members) {
        const lookupName = member.name === 'constructor' ? sym.name : member.name;
        if (!new RegExp(`\\b${lookupName.replaceAll('$', '\\$')}\\b`).test(memberContent)) {
          failures.push(`${memberPage} 缺少编译器解析的 TypeScript 公共成员: ${member.qualifiedName}`);
        }
      }
    }
  }

  return failures;
}
