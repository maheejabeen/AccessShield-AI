package com.accessshield.security;

import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Random secret created at startup and known only inside this server process.
 * The Simulation Lab adds it as a header so its own test traffic is marked "simulated".
 * External clients cannot guess it, so they cannot fake simulated traffic.
 */
@Component
public class SimulationKeyHolder {

    public static final String KEY_HEADER = "X-AS-Simulation-Key";
    public static final String IP_HEADER = "X-AS-Simulated-IP";

    private final String key;

    public SimulationKeyHolder() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        this.key = HexFormat.of().formatHex(b);
    }

    public String key() {
        return key;
    }

    public boolean matches(String candidate) {
        return candidate != null && java.security.MessageDigest.isEqual(candidate.getBytes(), key.getBytes());
    }
}
