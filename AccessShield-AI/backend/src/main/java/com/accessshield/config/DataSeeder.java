package com.accessshield.config;

import com.accessshield.detection.RuleService;
import com.accessshield.model.Organization;
import com.accessshield.model.Role;
import com.accessshield.model.User;
import com.accessshield.repository.OrganizationRepository;
import com.accessshield.repository.UserRepository;
import com.accessshield.service.SimulationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.UUID;

/** Creates default rules, the demo organization, demo users and the internal lab accounts. */
@Component
public class DataSeeder implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);

    private final RuleService rules;
    private final OrganizationRepository organizations;
    private final UserRepository users;
    private final PasswordEncoder encoder;

    @Value("${app.seed.demo-users:true}")
    private boolean seedDemoUsers;
    @Value("${app.seed.admin-password}")
    private String adminPassword;
    @Value("${app.seed.employee-password}")
    private String employeePassword;

    public DataSeeder(RuleService rules, OrganizationRepository organizations, UserRepository users, PasswordEncoder encoder) {
        this.rules = rules;
        this.organizations = organizations;
        this.users = users;
        this.encoder = encoder;
    }

    @Override
    public void run(String... args) {
        rules.ensureDefaults();

        Organization org = organizations.findAll().stream().findFirst()
                .orElseGet(() -> organizations.save(new Organization("Demo Organization", "ENTERPRISE")));

        // Lab accounts: random unknown passwords, hidden from user lists, used only by the simulation lab.
        createIfMissing(SimulationService.SIM_EMPLOYEE, "Lab Employee", UUID.randomUUID() + "Aa1!", Role.EMPLOYEE, org, true, "Simulation Lab");
        createIfMissing(SimulationService.SIM_TARGET, "Lab Target", UUID.randomUUID() + "Aa1!", Role.EMPLOYEE, org, true, "Simulation Lab");

        if (seedDemoUsers) {
            boolean a = createIfMissing("admin@accessshield.local", "Security Administrator", adminPassword, Role.ADMIN, org, false, "Security Operations");
            boolean e = createIfMissing("employee@accessshield.local", "Demo Employee", employeePassword, Role.EMPLOYEE, org, false, "Finance");
            if (a || e) {
                log.warn("Demo accounts created: admin@accessshield.local and employee@accessshield.local "
                        + "(see README for passwords). Set SEED_DEMO_USERS=false and change passwords in production.");
            }
        }
    }

    private boolean createIfMissing(String email, String name, String password, Role role, Organization org,
                                    boolean system, String department) {
        if (users.existsByEmailIgnoreCase(email)) return false;
        User u = new User();
        u.setEmail(email);
        u.setFullName(name);
        u.setPasswordHash(encoder.encode(password));
        u.setRole(role);
        u.setOrganization(org);
        u.setSystemAccount(system);
        u.setDepartment(department);
        u.setPasswordChangedAt(Instant.now());
        users.save(u);
        return true;
    }
}
