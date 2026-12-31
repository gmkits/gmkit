import java.io.File;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;

/** Validate the published POMs, independent of Maven's active profiles and local settings. */
public final class ReleasePomCheck {
    private static final String BC = "dependencies/dependency[groupId='org.bouncycastle' and artifactId='bcprov-jdk18on']";

    private static Document parse(String path) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        return factory.newDocumentBuilder().parse(new File(path));
    }

    private static void require(Document pom, String expression, String message) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        if (!(Boolean) xpath.evaluate(expression, pom.getDocumentElement(), XPathConstants.BOOLEAN)) {
            throw new IllegalStateException(message);
        }
    }

    public static void main(String[] args) throws Exception {
        Document parent = parse(args[0]);
        Document sm9 = parse(args[1]);
        String version = args[2];
        if (!version.matches("[0-9]+(?:[.-][a-zA-Z0-9]+)*")) throw new IllegalArgumentException("Invalid version");
        String coordinates = "groupId='cn.gmkit' and artifactId='gmkit-parent' and version='" + version + "'";
        require(parent, coordinates, "Unexpected published parent POM");
        require(sm9, "artifactId='gmkit-sm9' and parent[" + coordinates + "]", "Unexpected gmkit-sm9 parent");
        require(parent, "properties/bouncycastle.version='1.87'", "Expected Bouncy Castle 1.87");
        String compile = "(not(scope) or scope='compile') and (not(optional) or optional='false')"
            + " and not(classifier) and (not(type) or type='jar')";
        String managed = "dependencyManagement/" + BC;
        require(parent, "count(" + managed + ")=1 and " + managed + "[" + compile
            + " and version='${bouncycastle.version}']", "Parent must manage bcprov-jdk18on");
        require(sm9, "not(properties/bouncycastle.version) and not(" + managed + ") and count(" + BC + ")=1"
            + " and " + BC + "[" + compile + " and not(version)]",
            "gmkit-sm9 requires a non-optional compile dependency on the parent-managed bcprov-jdk18on");
    }
}
