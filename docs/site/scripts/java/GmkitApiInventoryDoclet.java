import com.sun.source.doctree.DocCommentTree;
import com.sun.source.doctree.DocTree;
import com.sun.source.doctree.ParamTree;
import com.sun.source.doctree.ReturnTree;
import com.sun.source.doctree.ThrowsTree;
import com.sun.source.util.DocTrees;
import jdk.javadoc.doclet.Doclet;
import jdk.javadoc.doclet.DocletEnvironment;
import jdk.javadoc.doclet.Reporter;

import javax.lang.model.SourceVersion;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;
import javax.tools.Diagnostic;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * JDK 21 Doclet for GMKit public Java API member, overload, and inherited-documentation verification.
 * Runs exclusively in the documentation toolchain; never packaged into production artifacts.
 */
public final class GmkitApiInventoryDoclet implements Doclet {

    private static final Set<String> IGNORED_JDK_OWNER_TYPES = new HashSet<>(Arrays.asList(
        "java.lang.Object",
        "java.lang.Enum",
        "java.lang.Throwable",
        "java.lang.Exception",
        "java.lang.RuntimeException",
        "java.io.Serializable",
        "java.lang.Comparable",
        "java.lang.AutoCloseable"
    ));

    private Reporter reporter;
    private String outputPath;

    @Override
    public void init(Locale locale, Reporter reporter) {
        this.reporter = reporter;
    }

    @Override
    public String getName() {
        return "GmkitApiInventoryDoclet";
    }

    @Override
    public Set<? extends Option> getSupportedOptions() {
        Option outOption = new Option() {
            @Override
            public int getArgumentCount() {
                return 1;
            }

            @Override
            public String getDescription() {
                return "Output JSON inventory file path";
            }

            @Override
            public Kind getKind() {
                return Kind.STANDARD;
            }

            @Override
            public List<String> getNames() {
                return Collections.singletonList("-out");
            }

            @Override
            public String getParameters() {
                return "<file>";
            }

            @Override
            public boolean process(String option, List<String> arguments) {
                outputPath = arguments.get(0);
                return true;
            }
        };
        return Collections.singleton(outOption);
    }

    @Override
    public SourceVersion getSupportedSourceVersion() {
        return SourceVersion.latest();
    }

    @Override
    public boolean run(DocletEnvironment environment) {
        if (outputPath == null || outputPath.trim().isEmpty()) {
            reporter.print(Diagnostic.Kind.ERROR, "Missing required -out <file> option");
            return false;
        }

        Elements elements = environment.getElementUtils();
        Types types = environment.getTypeUtils();
        DocTrees docTrees = environment.getDocTrees();

        Set<TypeElement> publicTypes = new LinkedHashSet<>();
        for (Element element : environment.getIncludedElements()) {
            collectPublicTypes(element, environment, publicTypes);
        }

        List<TypeElement> sortedTypes = new ArrayList<>(publicTypes);
        sortedTypes.sort(Comparator.comparing(t -> t.getQualifiedName().toString()));

        List<String> violations = new ArrayList<>();
        List<String> typeJsonBlocks = new ArrayList<>();
        int topLevelCount = 0;
        int nestedCount = 0;
        int totalMembers = 0;
        int totalCallables = 0;

        for (TypeElement type : sortedTypes) {
            String fqcn = type.getQualifiedName().toString();
            boolean isNested = type.getEnclosingElement().getKind() != ElementKind.PACKAGE;
            if (isNested) nestedCount++;
            else topLevelCount++;

            TypeElement topLevel = topLevelOf(type);
            String topLevelFqcn = topLevel.getQualifiedName().toString();

            DocCommentTree typeDoc = docTrees.getDocCommentTree(type);
            String typeSummary = extractBodyText(typeDoc);
            if (typeSummary.isEmpty()) {
                violations.add(fqcn + ": 缺少公共类型 Javadoc 说明");
            }

            List<Element> allMembers = new ArrayList<>(elements.getAllMembers(type));
            allMembers.sort(Comparator.comparing(GmkitApiInventoryDoclet::memberSortKey));

            Set<String> memberSimpleNames = new LinkedHashSet<>();
            List<String> memberJsonEntries = new ArrayList<>();

            for (Element member : allMembers) {
                ElementKind kind = member.getKind();
                if (kind != ElementKind.CONSTRUCTOR
                    && kind != ElementKind.METHOD
                    && kind != ElementKind.FIELD
                    && kind != ElementKind.ENUM_CONSTANT) {
                    continue;
                }
                if (!member.getModifiers().contains(Modifier.PUBLIC)) {
                    continue;
                }

                Element owner = member.getEnclosingElement();
                String ownerFqcn = (owner instanceof TypeElement)
                    ? ((TypeElement) owner).getQualifiedName().toString()
                    : "";
                if (kind == ElementKind.CONSTRUCTOR && !owner.equals(type)) {
                    continue;
                }
                if (IGNOROREDOwner(ownerFqcn)) {
                    continue;
                }
                if (type.getKind() == ElementKind.ENUM && kind == ElementKind.METHOD
                    && isSyntheticEnumMethod((ExecutableElement) member)) {
                    continue;
                }

                boolean inherited = !owner.equals(type);
                String memberName = kind == ElementKind.CONSTRUCTOR
                    ? type.getSimpleName().toString()
                    : member.getSimpleName().toString();
                memberSimpleNames.add(memberName);
                totalMembers++;

                if (kind == ElementKind.CONSTRUCTOR || kind == ElementKind.METHOD) {
                    totalCallables++;
                    ExecutableElement exec = (ExecutableElement) member;
                    String sig = formatSignature(type, exec);
                    EffectiveDoc doc = resolveExecutableDoc(type, exec, elements, types, docTrees);

                    if (doc.summary.isEmpty()) {
                        violations.add(fqcn + "#" + sig + ": 缺少公开构造器/方法 Javadoc 说明");
                    }
                    for (VariableElement param : exec.getParameters()) {
                        String paramName = param.getSimpleName().toString();
                        String paramDesc = doc.params.get(paramName);
                        if (paramDesc == null || paramDesc.isEmpty()) {
                            violations.add(fqcn + "#" + sig + ": 缺少 @param " + paramName + " 说明");
                        }
                    }
                    if (kind == ElementKind.METHOD && exec.getReturnType().getKind() != TypeKind.VOID) {
                        if (doc.returnText.isEmpty()) {
                            violations.add(fqcn + "#" + sig + ": 非 void 方法缺少 @return 说明");
                        }
                    }
                    for (TypeMirror thrown : exec.getThrownTypes()) {
                        String thrownSimple = simpleTypeName(thrown.toString());
                        if (!hasMatchingThrowsTag(doc.throwsTags, thrown.toString(), thrownSimple)) {
                            violations.add(fqcn + "#" + sig + ": 声明抛出的异常缺少 @throws " + thrownSimple);
                        }
                    }

                    memberJsonEntries.add(String.format(
                        "{\"name\":%s,\"kind\":%s,\"signature\":%s,\"inherited\":%s,\"declaringType\":%s}",
                        jsonString(memberName),
                        jsonString(kind.name().toLowerCase(Locale.ROOT)),
                        jsonString(sig),
                        inherited ? "true" : "false",
                        jsonString(ownerFqcn)
                    ));
                } else {
                    DocCommentTree fieldDoc = docTrees.getDocCommentTree(member);
                    String fieldSummary = extractBodyText(fieldDoc);
                    if (fieldSummary.isEmpty()) {
                        violations.add(fqcn + "#" + memberName + ": 缺少公开字段/枚举常量 Javadoc 说明");
                    }
                    memberJsonEntries.add(String.format(
                        "{\"name\":%s,\"kind\":%s,\"signature\":%s,\"inherited\":%s,\"declaringType\":%s}",
                        jsonString(memberName),
                        jsonString(kind.name().toLowerCase(Locale.ROOT)),
                        jsonString(memberName),
                        inherited ? "true" : "false",
                        jsonString(ownerFqcn)
                    ));
                }
            }

            List<String> nameJson = new ArrayList<>();
            for (String n : memberSimpleNames) nameJson.add(jsonString(n));

            typeJsonBlocks.add(String.format(
                "{\"fqcn\":%s,\"topLevelFqcn\":%s,\"simpleName\":%s,\"kind\":%s,\"nested\":%s,\"memberNames\":[%s],\"members\":[%s]}",
                jsonString(fqcn),
                jsonString(topLevelFqcn),
                jsonString(type.getSimpleName().toString()),
                jsonString(type.getKind().name().toLowerCase(Locale.ROOT)),
                isNested ? "true" : "false",
                String.join(",", nameJson),
                String.join(",", memberJsonEntries)
            ));
        }

        List<String> violationJson = new ArrayList<>();
        for (String v : violations) violationJson.add(jsonString(v));

        String json = String.format(
            "{\n" +
            "  \"schemaVersion\": 1,\n" +
            "  \"summary\": {\n" +
            "    \"javaPublicTypes\": %d,\n" +
            "    \"javaPublicNestedTypes\": %d,\n" +
            "    \"javaPublicMembers\": %d,\n" +
            "    \"javaPublicCallables\": %d\n" +
            "  },\n" +
            "  \"violations\": [%s],\n" +
            "  \"types\": [\n    %s\n  ]\n" +
            "}\n",
            topLevelCount,
            nestedCount,
            totalMembers,
            totalCallables,
            String.join(", ", violationJson),
            String.join(",\n    ", typeJsonBlocks)
        );

        try {
            Path out = Paths.get(outputPath);
            if (out.getParent() != null) Files.createDirectories(out.getParent());
            Files.write(out, json.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ex) {
            reporter.print(Diagnostic.Kind.ERROR, "Failed writing Doclet inventory: " + ex.getMessage());
            return false;
        }

        for (String violation : violations) {
            reporter.print(Diagnostic.Kind.ERROR, "[gmkit-doclet] " + violation);
        }
        return violations.isEmpty();
    }

    private static boolean IGNOROREDOwner(String ownerFqcn) {
        return IGNORED_JDK_OWNER_TYPES.contains(ownerFqcn);
    }

    private static void collectPublicTypes(Element element, DocletEnvironment env, Set<TypeElement> out) {
        ElementKind kind = element.getKind();
        if ((kind == ElementKind.CLASS || kind == ElementKind.INTERFACE || kind == ElementKind.ENUM)
            && element instanceof TypeElement) {
            TypeElement type = (TypeElement) element;
            if (!type.getModifiers().contains(Modifier.PUBLIC) || !isPubliclyAccessible(type)) {
                return;
            }
            if (env.isIncluded(type)) {
                out.add(type);
            }
            for (Element enclosed : type.getEnclosedElements()) {
                collectPublicTypes(enclosed, env, out);
            }
        }
    }

    private static boolean isPubliclyAccessible(TypeElement type) {
        Element cursor = type;
        while (cursor != null && cursor.getKind() != ElementKind.PACKAGE) {
            if (!cursor.getModifiers().contains(Modifier.PUBLIC)) return false;
            cursor = cursor.getEnclosingElement();
        }
        return true;
    }

    private static TypeElement topLevelOf(TypeElement type) {
        TypeElement current = type;
        while (current.getEnclosingElement() instanceof TypeElement) {
            current = (TypeElement) current.getEnclosingElement();
        }
        return current;
    }

    private static boolean isSyntheticEnumMethod(ExecutableElement exec) {
        String name = exec.getSimpleName().toString();
        if ("values".equals(name) && exec.getParameters().isEmpty()) return true;
        return "valueOf".equals(name)
            && exec.getParameters().size() == 1
            && "java.lang.String".equals(exec.getParameters().get(0).asType().toString());
    }

    private static String memberSortKey(Element element) {
        if (element instanceof ExecutableElement) {
            ExecutableElement exec = (ExecutableElement) element;
            StringBuilder sb = new StringBuilder(exec.getKind().name()).append(':').append(exec.getSimpleName()).append('(');
            for (int i = 0; i < exec.getParameters().size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(exec.getParameters().get(i).asType().toString());
            }
            return sb.append(')').toString();
        }
        return element.getKind().name() + ":" + element.getSimpleName().toString();
    }

    private static String formatSignature(TypeElement ownerType, ExecutableElement exec) {
        String name = exec.getKind() == ElementKind.CONSTRUCTOR
            ? ownerType.getSimpleName().toString()
            : exec.getSimpleName().toString();
        List<String> params = new ArrayList<>();
        for (VariableElement param : exec.getParameters()) {
            params.add(param.asType().toString());
        }
        return name + "(" + String.join(", ", params) + ")";
    }

    private static final class EffectiveDoc {
        String summary = "";
        final Map<String, String> params = new LinkedHashMap<>();
        String returnText = "";
        final Map<String, String> throwsTags = new HashMap<>();
    }

    private static EffectiveDoc resolveExecutableDoc(
        TypeElement currentType,
        ExecutableElement method,
        Elements elements,
        Types types,
        DocTrees docTrees
    ) {
        List<ExecutableElement> hierarchy = new ArrayList<>();
        hierarchy.add(method);
        if (method.getKind() == ElementKind.METHOD) {
            collectOverriddenMethods(currentType, method, elements, types, new HashSet<>(), hierarchy);
        }

        EffectiveDoc resolved = new EffectiveDoc();
        for (ExecutableElement candidate : hierarchy) {
            DocCommentTree tree = docTrees.getDocCommentTree(candidate);
            if (tree == null) continue;

            String candidateBody = stripInheritDoc(extractBodyText(tree));
            if (resolved.summary.isEmpty() && !candidateBody.isEmpty()) {
                resolved.summary = candidateBody;
            }
            for (DocTree block : tree.getBlockTags()) {
                if (block instanceof ParamTree) {
                    ParamTree pt = (ParamTree) block;
                    if (pt.isTypeParameter()) continue;
                    String pName = pt.getName().getName().toString();
                    String pDesc = stripInheritDoc(joinTrees(pt.getDescription()));
                    if (!pDesc.isEmpty() && !resolved.params.containsKey(pName)) {
                        resolved.params.put(pName, pDesc);
                    }
                } else if (block instanceof ReturnTree) {
                    ReturnTree rt = (ReturnTree) block;
                    String rDesc = stripInheritDoc(joinTrees(rt.getDescription()));
                    if (resolved.returnText.isEmpty() && !rDesc.isEmpty()) {
                        resolved.returnText = rDesc;
                    }
                } else if (block instanceof ThrowsTree) {
                    ThrowsTree tt = (ThrowsTree) block;
                    String exName = tt.getExceptionName() != null ? tt.getExceptionName().toString() : "";
                    String exDesc = stripInheritDoc(joinTrees(tt.getDescription()));
                    if (!exName.isEmpty() && !exDesc.isEmpty() && !resolved.throwsTags.containsKey(exName)) {
                        resolved.throwsTags.put(exName, exDesc);
                    }
                }
            }
        }
        return resolved;
    }

    private static void collectOverriddenMethods(
        TypeElement current,
        ExecutableElement target,
        Elements elements,
        Types types,
        Set<String> visitedTypes,
        List<ExecutableElement> out
    ) {
        if (current == null || !visitedTypes.add(current.getQualifiedName().toString())) return;

        List<TypeMirror> supertypes = new ArrayList<>();
        if (current.getSuperclass() != null && current.getSuperclass().getKind() != TypeKind.NONE) {
            supertypes.add(current.getSuperclass());
        }
        supertypes.addAll(current.getInterfaces());

        for (TypeMirror superMirror : supertypes) {
            Element superElem = types.asElement(superMirror);
            if (!(superElem instanceof TypeElement)) continue;
            TypeElement superType = (TypeElement) superElem;
            for (Element enclosed : superType.getEnclosedElements()) {
                if (enclosed.getKind() == ElementKind.METHOD) {
                    ExecutableElement superMethod = (ExecutableElement) enclosed;
                    if (superMethod.getSimpleName().equals(target.getSimpleName())
                        && (superMethod.equals(target) || elements.overrides(target, superMethod, current))) {
                        if (!out.contains(superMethod)) out.add(superMethod);
                    }
                }
            }
            collectOverriddenMethods(superType, target, elements, types, visitedTypes, out);
        }
    }

    private static boolean hasMatchingThrowsTag(Map<String, String> tags, String fullType, String simpleType) {
        for (String key : tags.keySet()) {
            if (key.equals(fullType) || key.equals(simpleType) || simpleTypeName(key).equals(simpleType)) {
                return true;
            }
        }
        return false;
    }

    private static String simpleTypeName(String typeName) {
        String withoutGenerics = typeName.replaceAll("<.*>", "");
        int dot = withoutGenerics.lastIndexOf('.');
        return dot >= 0 ? withoutGenerics.substring(dot + 1) : withoutGenerics;
    }

    private static String extractBodyText(DocCommentTree tree) {
        if (tree == null) return "";
        return joinTrees(tree.getFullBody());
    }

    private static String joinTrees(List<? extends DocTree> trees) {
        if (trees == null || trees.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (DocTree t : trees) sb.append(t.toString());
        return sb.toString().trim();
    }

    private static String stripInheritDoc(String text) {
        return text == null ? "" : text.replace("{@inheritDoc}", "").trim();
    }

    private static String jsonString(String value) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
