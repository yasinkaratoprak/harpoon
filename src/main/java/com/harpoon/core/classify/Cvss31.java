package com.harpoon.core.classify;

/** FIRST CVSS 3.1 specification §7.1–7.5, including Appendix A Roundup.
 * https://www.first.org/cvss/v3.1/specification-document */
final class Cvss31 {
    private Cvss31() { }
    static double score(Cvss v) {
        boolean changed = v.value("S").equals("C");
        double iss = 1 - (1-impact(v.value("C"))) * (1-impact(v.value("I"))) * (1-impact(v.value("A")));
        double baseImpact = changed ? 7.52*(iss-.029)-3.25*Math.pow(iss-.02,15) : 6.42*iss;
        double base = baseImpact <= 0 ? 0 : roundup(Math.min((baseImpact + exploit(v, false, changed)) * (changed ? 1.08 : 1), 10));
        double temporal = temporal(v);
        boolean environmental = v.metrics().keySet().stream().anyMatch(k -> (k.startsWith("M") || k.equals("CR") || k.equals("IR") || k.equals("AR")) && !v.value(k).equals("X"));
        if (!environmental) return roundup(base * temporal);
        changed = modified(v,"S").equals("C");
        double miss = Math.min(1 - (1-impact(modified(v,"C"))*requirement(v.value("CR")))
                * (1-impact(modified(v,"I"))*requirement(v.value("IR")))
                * (1-impact(modified(v,"A"))*requirement(v.value("AR"))), .915);
        double mi = changed ? 7.52*(miss-.029)-3.25*Math.pow(miss*.9731-.02,13) : 6.42*miss;
        return mi <= 0 ? 0 : roundup(roundup(Math.min((mi+exploit(v,true,changed))*(changed ? 1.08 : 1),10))*temporal);
    }
    private static String modified(Cvss v, String key) { return v.value("M"+key).equals("X") ? v.value(key) : v.value("M"+key); }
    private static double exploit(Cvss v, boolean modified, boolean changed) {
        String av = modified ? modified(v,"AV") : v.value("AV");
        String ac = modified ? modified(v,"AC") : v.value("AC");
        String pr = modified ? modified(v,"PR") : v.value("PR");
        String ui = modified ? modified(v,"UI") : v.value("UI");
        return 8.22 * switch(av) { case "N" -> .85; case "A" -> .62; case "L" -> .55; default -> .2; }
                * (ac.equals("L") ? .77 : .44)
                * switch(pr) { case "N" -> .85; case "L" -> changed ? .68 : .62; default -> changed ? .5 : .27; }
                * (ui.equals("N") ? .85 : .62);
    }
    private static double impact(String v) { return switch(v) { case "H" -> .56; case "L" -> .22; default -> 0; }; }
    private static double requirement(String v) { return switch(v) { case "H" -> 1.5; case "L" -> .5; default -> 1; }; }
    private static double temporal(Cvss v) {
        return switch(v.value("E")) { case "F" -> .97; case "P" -> .94; case "U" -> .91; default -> 1; }
                * switch(v.value("RL")) { case "W" -> .97; case "T" -> .96; case "O" -> .95; default -> 1; }
                * switch(v.value("RC")) { case "R" -> .96; case "U" -> .92; default -> 1; };
    }
    private static double roundup(double value) {
        long scaled = Math.round(value * 100000);
        return scaled % 10000 == 0 ? scaled / 100000.0 : (scaled / 10000 + 1) / 10.0;
    }
}
