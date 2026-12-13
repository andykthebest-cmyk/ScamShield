import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Checks data/rules.json and data/brands.json before they reach the engine. */
public class DataValidator {
    public static void main(String[] args) throws IOException {
        Path dir = Paths.get(args.length > 0 ? args[0] : "data");
        String rules = read(dir.resolve("rules.json"));
        String brands = read(dir.resolve("brands.json"));
        List<String> errors = new ArrayList<>();
        Set<String> cats = new HashSet<>();
        int phraseCount = 0, n = 0;

        Matcher om = Pattern.compile("\\{[^{}]*\\}").matcher(rules);
        while (om.find()) {
            n++;
            String o = om.group();
            String cat = str(o, "category");
            if (cat == null) { errors.add("Rule #" + n + " has no category."); continue; }
            if (!cats.add(cat)) errors.add("Duplicate category: " + cat);
            if (str(o, "title") == null) errors.add(cat + ": missing title");
            if (str(o, "advice") == null) errors.add(cat + ": missing advice");

            Matcher wm = Pattern.compile("\"weight\"\\s*:\\s*(\\d+)").matcher(o);
            if (!wm.find() || Integer.parseInt(wm.group(1)) < 1 || Integer.parseInt(wm.group(1)) > 50)
                errors.add(cat + ": weight must be a whole number from 1 to 50");

            List<String> phrases = list(o, "phrases");
            if (phrases.isEmpty()) errors.add(cat + ": needs at least one phrase");
            for (String p : phrases) {
                if (!p.matches("[a-z0-9 ]+"))
                    errors.add(cat + ": phrase must be lowercase letters, digits and spaces only: \"" + p + "\"");
            }
            phraseCount += phrases.size();
        }
        if (n == 0) errors.add("No rules found.");

        int b = 0;
        Matcher bm = Pattern.compile("\\{[^{}]*\\}").matcher(brands);
        while (bm.find()) {
            b++;
            List<String> names = list(bm.group(), "names");
            List<String> domains = list(bm.group(), "domains");
            if (names.isEmpty() || domains.isEmpty()) errors.add("Brand #" + b + " needs names and domains");
            for (String s : names)
                if (!s.matches("[a-z]+")) errors.add("Brand name must be lowercase letters only: " + s);
            for (String s : domains)
                if (!s.matches("[a-z0-9.-]+\\.[a-z]+")) errors.add("Bad domain: " + s);
        }

        if (errors.isEmpty()) {
            System.out.println("OK: " + n + " rule categories, " + phraseCount + " phrases, " + b + " brands.");
        } else {
            errors.forEach(e -> System.out.println("ERROR: " + e));
            System.exit(1);
        }
    }

    private static String str(String obj, String key) {
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"").matcher(obj);
        return m.find() ? m.group(1) : null;
    }

    private static List<String> list(String obj, String key) {
        List<String> out = new ArrayList<>();
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*\\[(.*?)\\]", Pattern.DOTALL).matcher(obj);
        if (m.find()) {
            Matcher s = Pattern.compile("\"([^\"]*)\"").matcher(m.group(1));
            while (s.find()) out.add(s.group(1));
        }
        return out;
    }

    private static String read(Path p) throws IOException {
        return new String(Files.readAllBytes(p), StandardCharsets.UTF_8);
    }
}