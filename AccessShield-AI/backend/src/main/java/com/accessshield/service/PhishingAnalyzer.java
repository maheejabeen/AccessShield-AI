package com.accessshield.service;

import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Heuristic phishing analysis for URLs and emails.
 * It explains every indicator it finds. It is an early-warning aid, not a guarantee:
 * a "safe" result does not prove a link is safe.
 */
@Service
public class PhishingAnalyzer {

    public record Indicator(String name, String explanation, int weight) {
    }

    public record Result(int score, String verdict, List<Indicator> indicators, List<String> advice, Map<String, Object> extra) {
    }

    private static final Pattern IPV4_HOST = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern URL_IN_TEXT = Pattern.compile("(https?://[^\\s\"'<>()]+|www\\.[^\\s\"'<>()]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern EMAIL_DOMAIN = Pattern.compile("@([A-Za-z0-9.-]+\\.[A-Za-z]{2,})");

    private static final Set<String> RISKY_TLDS = Set.of("zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq",
            "work", "click", "link", "country", "kim", "rest", "support", "buzz", "cam", "icu", "monster");
    private static final Set<String> SHORTENERS = Set.of("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
            "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly");
    private static final Set<String> FREE_MAIL = Set.of("gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
            "proton.me", "protonmail.com", "aol.com", "mail.com", "yandex.com", "gmx.com", "rediffmail.com");
    /** brand keyword -> official registrable domains */
    private static final Map<String, List<String>> BRANDS = Map.ofEntries(
            Map.entry("paypal", List.of("paypal.com")),
            Map.entry("microsoft", List.of("microsoft.com", "live.com", "office.com", "microsoftonline.com")),
            Map.entry("office365", List.of("office.com", "microsoft.com")),
            Map.entry("outlook", List.of("outlook.com", "live.com", "office.com")),
            Map.entry("google", List.of("google.com", "google.co.in", "gmail.com")),
            Map.entry("apple", List.of("apple.com", "icloud.com")),
            Map.entry("icloud", List.of("icloud.com", "apple.com")),
            Map.entry("amazon", List.of("amazon.com", "amazon.in", "amazon.co.uk")),
            Map.entry("netflix", List.of("netflix.com")),
            Map.entry("facebook", List.of("facebook.com", "fb.com")),
            Map.entry("instagram", List.of("instagram.com")),
            Map.entry("linkedin", List.of("linkedin.com")),
            Map.entry("sbi", List.of("onlinesbi.sbi", "sbi.co.in", "sbi.bank.in")),
            Map.entry("hdfc", List.of("hdfcbank.com", "hdfc.bank.in")),
            Map.entry("icici", List.of("icicibank.com", "icici.bank.in")),
            Map.entry("paytm", List.of("paytm.com")),
            Map.entry("dhl", List.of("dhl.com")),
            Map.entry("fedex", List.of("fedex.com")),
            Map.entry("whatsapp", List.of("whatsapp.com")));
    private static final List<String> SENSITIVE_WORDS = List.of("login", "signin", "sign-in", "verify", "update", "secure",
            "account", "password", "wallet", "kyc", "confirm", "unlock", "suspend", "billing", "auth");

    // ------------------------------------------------------------------- URL

    public Result analyzeUrl(String rawUrl) {
        List<Indicator> ind = new ArrayList<>();
        String raw = rawUrl.trim();
        String withScheme = raw.matches("(?i)^[a-z][a-z0-9+.-]*://.*") ? raw : "http://" + raw;
        URI uri;
        try {
            uri = URI.create(withScheme.replace(" ", "%20"));
        } catch (IllegalArgumentException e) {
            ind.add(new Indicator("Malformed URL", "The link cannot be parsed as a normal web address.", 30));
            return build(ind, Map.of("host", "unknown"), List.of());
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        String rest = (uri.getRawPath() == null ? "" : uri.getRawPath()) + "?" + (uri.getRawQuery() == null ? "" : uri.getRawQuery());

        if (!scheme.equals("http") && !scheme.equals("https")) {
            ind.add(new Indicator("Unusual scheme", "Uses '" + scheme + ":' instead of a normal web link.", 25));
        } else if (scheme.equals("http")) {
            ind.add(new Indicator("No HTTPS", "The connection is not encrypted. Real login pages always use HTTPS.", 10));
        }
        if (uri.getRawUserInfo() != null || (uri.getRawAuthority() != null && uri.getRawAuthority().contains("@"))) {
            ind.add(new Indicator("'@' trick in address", "Text before '@' is ignored by browsers; it is often used to hide the real site.", 25));
            String decoy = String.valueOf(uri.getRawUserInfo()).toLowerCase(Locale.ROOT);
            BRANDS.keySet().stream().filter(decoy::contains).findFirst().ifPresent(b ->
                    ind.add(new Indicator("Brand used as decoy", "'" + b + "' appears before '@' but the real site is " + uri.getHost() + ".", 30)));
        }
        if (host.isEmpty()) {
            ind.add(new Indicator("No host name", "The link has no valid website name.", 30));
        } else {
            if (IPV4_HOST.matcher(host).matches()) {
                ind.add(new Indicator("IP address instead of domain", "Legitimate companies use domain names, not raw IP addresses.", 25));
            }
            if (host.contains("xn--")) {
                ind.add(new Indicator("Punycode / look-alike characters", "Uses international characters that can imitate real brand names.", 20));
            }
            String tld = host.contains(".") ? host.substring(host.lastIndexOf('.') + 1) : "";
            if (RISKY_TLDS.contains(tld)) {
                ind.add(new Indicator("High-risk domain ending", "'." + tld + "' domains are frequently used in phishing campaigns.", 15));
            }
            if (SHORTENERS.contains(host)) {
                ind.add(new Indicator("URL shortener", "The real destination is hidden behind a short link.", 15));
            }
            long dots = host.chars().filter(c -> c == '.').count();
            if (dots >= 4) {
                ind.add(new Indicator("Many sub-domains", "Long chains of sub-domains are used to look like a real brand.", 10));
            }
            long hyphens = host.chars().filter(c -> c == '-').count();
            if (hyphens >= 3) {
                ind.add(new Indicator("Many hyphens in domain", "Domains like secure-login-verify-bank are a common phishing pattern.", 10));
            } else if (hyphens >= 1 && SENSITIVE_WORDS.stream().anyMatch(host::contains)) {
                ind.add(new Indicator("Security words in domain", "Domain mixes hyphens with words like 'secure' or 'login'.", 10));
            }
            brandCheck(host, ind);
        }
        if (uri.getPort() != -1 && uri.getPort() != 80 && uri.getPort() != 443) {
            ind.add(new Indicator("Non-standard port", "Uses port " + uri.getPort() + ", unusual for public websites.", 10));
        }
        String lowerRest = rest.toLowerCase(Locale.ROOT);
        int words = 0;
        for (String w : SENSITIVE_WORDS) {
            if (lowerRest.contains(w)) words++;
        }
        if (words > 0) {
            ind.add(new Indicator("Credential-related words", words + " word(s) like 'login', 'verify' or 'account' in the link path.", Math.min(words * 5, 15)));
        }
        if (raw.length() > 100) {
            ind.add(new Indicator("Very long URL", "Long links are often used to hide the real destination.", 10));
        }
        if (lowerRest.contains("http%3a") || lowerRest.contains("http:") || lowerRest.contains("redirect=") || lowerRest.contains("url=http")) {
            ind.add(new Indicator("Embedded redirect", "The link contains another link and may redirect you elsewhere.", 10));
        }
        long encoded = Pattern.compile("%[0-9a-fA-F]{2}").matcher(raw).results().count();
        if (encoded > 6) {
            ind.add(new Indicator("Heavy encoding", "Many encoded characters can hide what the link really says.", 10));
        }
        if (lowerRest.matches(".*\\.(exe|scr|apk|msi|bat|js|vbs|iso|zip)(\\?.*)?$")) {
            ind.add(new Indicator("Direct file download", "The link downloads a program or archive.", 15));
        }
        return build(ind, Map.of("host", host, "scheme", scheme), List.of());
    }

    private void brandCheck(String host, List<Indicator> ind) {
        String normalized = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
                .replace("rn", "m").replace("vv", "w");
        for (Map.Entry<String, List<String>> b : BRANDS.entrySet()) {
            String brand = b.getKey();
            boolean official = b.getValue().stream().anyMatch(d -> host.equals(d) || host.endsWith("." + d));
            if (official) return;
            if (host.contains(brand)) {
                ind.add(new Indicator("Brand name on wrong domain", "Mentions '" + brand + "' but is not an official "
                        + brand + " domain (" + String.join(", ", b.getValue()) + ").", 30));
                return;
            }
            if (normalized.contains(brand)) {
                ind.add(new Indicator("Look-alike brand spelling", "The domain imitates '" + brand
                        + "' using look-alike characters (for example 0 for o, 1 for l).", 30));
                return;
            }
        }
    }

    // ----------------------------------------------------------------- email

    public Result analyzeEmail(String sender, String subject, String body) {
        List<Indicator> ind = new ArrayList<>();
        String s = sender == null ? "" : sender.toLowerCase(Locale.ROOT);
        String subj = subject == null ? "" : subject.toLowerCase(Locale.ROOT);
        String text = subj + "\n" + (body == null ? "" : body.toLowerCase(Locale.ROOT));

        int urgency = countAny(text, "urgent", "immediately", "within 24 hours", "within 48 hours", "account suspended",
                "account will be", "final notice", "act now", "unusual activity", "suspicious activity", "last warning", "expire");
        if (urgency > 0) ind.add(new Indicator("Urgency or threats", urgency + " pressure phrase(s) such as 'urgent' or 'account suspended'.", Math.min(urgency * 8, 24)));

        int creds = countAny(text, "password", "otp", " pin", "cvv", "login details", "bank details", "card number",
                "verify your account", "confirm your identity", "aadhaar", "pan card", "net banking");
        if (creds > 0) ind.add(new Indicator("Asks for sensitive data", "Mentions passwords, OTP, PIN, card or identity details. Real organisations never ask for these by email.", 20));

        int money = countAny(text, "lottery", "prize", "winner", "gift card", "refund", "wire transfer", "bitcoin",
                "crypto", "cashback", "reward points", "invoice attached", "payment failed");
        if (money > 0) ind.add(new Indicator("Money or prize bait", "Offers money, refunds or prizes, or claims a failed payment.", 15));

        if (countAny(text, "dear customer", "dear user", "dear account holder", "dear client", "dear member", "valued customer") > 0) {
            ind.add(new Indicator("Generic greeting", "Does not use your name.", 10));
        }
        if (countAny(text, ".exe", ".scr", ".iso", ".html attachment", ".htm", "enable macros", "enable content", ".zip") > 0) {
            ind.add(new Indicator("Risky attachment", "Mentions executable, archive or macro attachments.", 15));
        }

        Matcher dm = EMAIL_DOMAIN.matcher(s);
        String senderDomain = dm.find() ? dm.group(1) : "";
        if (!senderDomain.isEmpty()) {
            String claimedBrand = BRANDS.keySet().stream().filter(text::contains).findFirst()
                    .orElse(BRANDS.keySet().stream().filter(s::contains).findFirst().orElse(null));
            if (FREE_MAIL.contains(senderDomain) && (claimedBrand != null || text.contains("bank") || text.contains("support team"))) {
                ind.add(new Indicator("Free email for official message", "Claims to be from a company or bank but sent from " + senderDomain + ".", 20));
            } else if (claimedBrand != null && BRANDS.get(claimedBrand).stream()
                    .noneMatch(d -> senderDomain.equals(d) || senderDomain.endsWith("." + d))) {
                ind.add(new Indicator("Sender domain mismatch", "Mentions '" + claimedBrand + "' but the sender domain is " + senderDomain + ".", 20));
            }
            Result domainCheck = analyzeUrl("https://" + senderDomain);
            domainCheck.indicators().stream()
                    .filter(i -> i.name().startsWith("Look-alike") || i.name().startsWith("High-risk") || i.name().startsWith("Punycode"))
                    .forEach(i -> ind.add(new Indicator("Sender: " + i.name(), i.explanation(), i.weight())));
        }

        List<String> links = new ArrayList<>();
        Matcher m = URL_IN_TEXT.matcher(body == null ? "" : body);
        int worst = 0;
        String worstLink = null;
        while (m.find() && links.size() < 20) {
            String link = m.group(1);
            links.add(link);
            Result r = analyzeUrl(link);
            if (r.score() > worst) {
                worst = r.score();
                worstLink = link;
            }
        }
        if (worst >= 30) {
            ind.add(new Indicator("Suspicious link inside", "Link " + truncate(worstLink) + " scored " + worst + "/100 on URL checks.", Math.min(worst * 6 / 10, 40)));
        }
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("senderDomain", senderDomain);
        extra.put("linksFound", links.size());
        return build(ind, extra, links);
    }

    // --------------------------------------------------------------- helpers

    private Result build(List<Indicator> ind, Map<String, Object> extraIn, List<String> links) {
        int score = Math.min(100, ind.stream().mapToInt(Indicator::weight).sum());
        String verdict = score >= 70 ? "LIKELY_PHISHING" : score >= 30 ? "SUSPICIOUS" : "LOW_RISK";
        List<String> advice = switch (verdict) {
            case "LIKELY_PHISHING" -> List.of("Do not click links or open attachments.", "Do not enter any password or OTP.",
                    "Report it to your security team and delete it.", "If you already entered your password, change it now and enable MFA.");
            case "SUSPICIOUS" -> List.of("Be careful. Verify the sender through a known phone number or official website.",
                    "Type the company's address yourself instead of clicking the link.");
            default -> List.of("No strong phishing signs found. Still check the sender before entering any credentials.");
        };
        Map<String, Object> extra = new LinkedHashMap<>(extraIn);
        if (!links.isEmpty()) extra.put("links", links);
        return new Result(score, verdict, ind, advice, extra);
    }

    private static int countAny(String text, String... words) {
        int n = 0;
        for (String w : words) if (text.contains(w)) n++;
        return n;
    }

    private static String truncate(String s) {
        return s == null ? "" : s.length() > 60 ? s.substring(0, 60) + "..." : s;
    }
}
