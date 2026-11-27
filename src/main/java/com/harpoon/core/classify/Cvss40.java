package com.harpoon.core.classify;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/** FIRST CVSS 4.0 specification §8.1–8.3 (MacroVectors, interpolation and rounding).
 * https://www.first.org/cvss/v4.0/specification-document
 * Port of FIRSTdotorg/cvss-v4-calculator c5b0d409, BSD-2-Clause.
 * Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors.
 * Redistribution conditions/disclaimer: bundled FIRST-LICENSE.txt. */
final class Cvss40 {
    private Cvss40() { }
    private static final Properties LOOKUP = loadLookup();
    private static final String[][] METRICS = {{"AV","PR","UI"}, {"AC","AT"},
            {"VC","VI","VA","CR","IR","AR"}, {"SC","SI","SA"}};
    private static final Map<String, String> LEVELS = Map.ofEntries(
            Map.entry("AV","NALP"), Map.entry("PR","NLH"), Map.entry("UI","NPA"),
            Map.entry("AC","LH"), Map.entry("AT","NP"), Map.entry("VC","HLN"),
            Map.entry("VI","HLN"), Map.entry("VA","HLN"), Map.entry("CR","HML"),
            Map.entry("IR","HML"), Map.entry("AR","HML"), Map.entry("SC","SHLN"),
            Map.entry("SI","SHLN"), Map.entry("SA","SHLN"));

    static double score(Cvss v) {
        if (List.of("VC","VI","VA","SC","SI","SA").stream().allMatch(k -> m(v,k).equals("N"))) return 0;
        int a = is(v,"AV","N") && is(v,"PR","N") && is(v,"UI","N") ? 0
                : !is(v,"AV","P") && (is(v,"AV","N") || is(v,"PR","N") || is(v,"UI","N")) ? 1 : 2;
        int b = is(v,"AC","L") && is(v,"AT","N") ? 0 : 1;
        int c = is(v,"VC","H") && is(v,"VI","H") ? 0 : is(v,"VC","H") || is(v,"VI","H") || is(v,"VA","H") ? 1 : 2;
        int d = is(v,"MSI","S") || is(v,"MSA","S") ? 0 : is(v,"SC","H") || is(v,"SI","H") || is(v,"SA","H") ? 1 : 2;
        int e = switch(m(v,"E")) { case "A" -> 0; case "P" -> 1; default -> 2; };
        int f = is(v,"CR","H") && is(v,"VC","H") || is(v,"IR","H") && is(v,"VI","H") || is(v,"AR","H") && is(v,"VA","H") ? 0 : 1;
        double value = lookup(a,b,c,d,e,f);
        double lower36;
        if (c == 0 && f == 0) lower36 = Math.max(lookup(a,b,c,d,e,f+1), lookup(a,b,c+1,d,e,f));
        else if (c == 1 && f == 0) lower36 = lookup(a,b,c,d,e,f+1);
        else if (f == 1 && c < 2) lower36 = lookup(a,b,c+1,d,e,f);
        else lower36 = lookup(a,b,c+1,d,e,f+1);
        double[] lower = {lookup(a+1,b,c,d,e,f), lookup(a,b+1,c,d,e,f), lower36,
                lookup(a,b,c,d+1,e,f), lookup(a,b,c,d,e+1,f)};
        double[] distance = {distance(v,0,MAX1[a]), distance(v,1,MAX2[b]),
                distance(v,2,MAX36[c][f]), distance(v,3,MAX4[d]), 0};
        double[] depth = {new int[]{1,4,5}[a]*.1, new int[]{1,2}[b]*.1,
                new int[][]{{7,6},{8,8},{0,10}}[c][f]*.1, new int[]{6,5,4}[d]*.1, 1};
        double total = 0;
        int count = 0;
        for (int i=0; i<lower.length; i++) {
            if (!Double.isNaN(lower[i])) {
                total += (value-lower[i])*(distance[i]/depth[i]);
                count++;
            }
        }
        return Math.round(Math.clamp(value-(count == 0 ? 0 : total/count),0,10)*10)/10.0;
    }
    private static double distance(Cvss v, int group, String[] maxima) {
        for (String max : maxima) {
            Map<String,String> highest = new java.util.HashMap<>();
            for (String pair : max.split("/")) {
                String[] parts = pair.split(":");
                highest.put(parts[0],parts[1]);
            }
            double total = 0;
            boolean valid = true;
            for (String key : METRICS[group]) {
                double delta = LEVELS.get(key).indexOf(m(v,key))/10.0 - LEVELS.get(key).indexOf(highest.get(key))/10.0;
                if (delta < 0) { valid=false; break; }
                total += delta;
            }
            if (valid) return total;
        }
        throw new IllegalStateException("No dominating vector");
    }
    private static boolean is(Cvss v, String key, String value) { return m(v,key).equals(value); }
    private static String m(Cvss v, String key) {
        String value = v.value(key);
        if (value.equals("X")) {
            if (key.equals("E")) return "A";
            if (key.equals("CR") || key.equals("IR") || key.equals("AR")) return "H";
        }
        String modified = v.value("M"+key);
        return modified.equals("X") ? value : modified;
    }
    private static double lookup(int a,int b,int c,int d,int e,int f) {
        String value = LOOKUP.getProperty(""+a+b+c+d+e+f);
        return value == null ? Double.NaN : Double.parseDouble(value);
    }
    private static Properties loadLookup() {
        Properties out = new Properties();
        try (var in = Cvss40.class.getResourceAsStream("cvss40-lookup.properties")) {
            if (in == null) throw new IOException("Missing CVSS 4.0 lookup");
            out.load(in);
            return out;
        } catch (IOException ex) { throw new ExceptionInInitializerError(ex); }
    }
    private static final String[][] MAX1 = {{"AV:N/PR:N/UI:N/"},{"AV:A/PR:N/UI:N/","AV:N/PR:L/UI:N/","AV:N/PR:N/UI:P/"},{"AV:P/PR:N/UI:N/","AV:A/PR:L/UI:P/"}};
    private static final String[][] MAX2 = {{"AC:L/AT:N/"},{"AC:H/AT:N/","AC:L/AT:P/"}};
    private static final String[][][] MAX36 = {{{"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"},{"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/","VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"}},{{"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/","VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"},{"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/","VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/","VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/","VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/","VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"}},{{},{"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"}}};
    private static final String[][] MAX4 = {{"SC:H/SI:S/SA:S/"},{"SC:H/SI:H/SA:H/"},{"SC:L/SI:L/SA:L/"}};
}
