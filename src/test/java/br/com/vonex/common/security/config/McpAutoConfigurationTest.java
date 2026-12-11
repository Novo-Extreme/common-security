package br.com.vonex.common.security.config;

import br.com.vonex.common.security.config.filter.SecurityFilter;
import br.com.vonex.common.security.service.JwtTokenValidator;
import br.com.vonex.common.security.service.McpRouteAllowlist;
import br.com.vonex.common.security.service.McpTokenVerifier;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/** Os beans do MCP sobem pela auto-configuracao so com {@code security.mcp.enabled=true}. */
class McpAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class))
            .withPropertyValues("security.secretKey=test-secret");

    @Test
    void mcpDisabledByDefault() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(JwtTokenValidator.class);
            assertThat(context).hasSingleBean(SecurityFilter.class);
            assertThat(context).doesNotHaveBean(McpTokenVerifier.class);
            assertThat(context).doesNotHaveBean(McpRouteAllowlist.class);
        });
    }

    @Test
    void mcpEnabledCreatesVerifierAndAllowlist() {
        runner.withPropertyValues(
                "security.mcp.enabled=true",
                "security.mcp.issuer=https://develop-xtreme.vonex.com.br/authentication",
                "security.mcp.jwks-uri=http://authentication-service:8080/authentication/oauth2/jwks",
                "security.mcp.allowed-routes=GET /api/v1/customers,POST /api/v1/customers/filter"
        ).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(McpTokenVerifier.class);
            assertThat(context.getBean(McpRouteAllowlist.class).size()).isEqualTo(2);
        });
    }

    @Test
    void mcpEnabledWithoutJwksFailsAtStartup() {
        runner.withPropertyValues(
                "security.mcp.enabled=true",
                "security.mcp.issuer=https://develop-xtreme.vonex.com.br/authentication"
        ).run(context -> assertThat(context).hasFailed());
    }
}
