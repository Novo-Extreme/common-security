package br.com.vonex.common.security.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Token do MCP do Comercial ({@code security.mcp.*}). O token e emitido pelo login OAuth do
 * authentication-service (RS256, chave publica no JWKS) e so vale nas rotas de {@code allowed-routes}.
 * Desligado (padrao), o servico recusa o token do MCP como hoje.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "security.mcp")
public class McpTokenProperties {

    /** Aceita o token do MCP. */
    private boolean enabled = false;

    /** Emissor esperado no claim {@code iss}. Ex.: https://develop-xtreme.vonex.com.br/authentication */
    private String issuer;

    /** JWKS do authentication-service. Usar o endereco interno do cluster. */
    private String jwksUri;

    /** Publico esperado no claim {@code aud}. */
    private String audience = "xtreme-api";

    /** Escopo exigido no claim {@code scope}. */
    private String scope = "mcp.comercial.read";

    /**
     * Rotas liberadas, no formato {@code "METODO /caminho"} sem o context path do servico, com padroes
     * Ant ({@code *}, {@code **}). Ex.: {@code GET /api/v1/customers/**}. Vazio = nenhuma rota.
     */
    private List<String> allowedRoutes = new ArrayList<>();

    /** Intervalo minimo entre duas leituras do JWKS quando aparece um kid desconhecido. */
    private Duration jwksMinRefreshInterval = Duration.ofMinutes(1);

    /** Timeout da leitura do JWKS. */
    private Duration jwksTimeout = Duration.ofSeconds(5);
}
