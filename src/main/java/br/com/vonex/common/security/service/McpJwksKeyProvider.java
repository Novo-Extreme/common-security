package br.com.vonex.common.security.service;

import com.auth0.jwt.interfaces.RSAKeyProvider;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Chaves publicas do token do MCP, lidas do JWKS do authentication-service. Guarda as chaves por kid e
 * so le o JWKS de novo quando aparece um kid desconhecido, no maximo uma vez por intervalo (troca de
 * chave sem reiniciar o servico, sem martelar o authentication com tokens forjados).
 */
@Slf4j
public class McpJwksKeyProvider implements RSAKeyProvider {

    private final URI jwksUri;
    private final Duration minRefreshInterval;
    private final Duration timeout;
    private final HttpClient httpClient;
    private final Clock clock;
    private final ObjectMapper objectMapper = new ObjectMapper();

    private final Map<String, RSAPublicKey> keys = new ConcurrentHashMap<>();
    private volatile Instant lastRefresh = Instant.EPOCH;

    public McpJwksKeyProvider(String jwksUri, Duration minRefreshInterval, Duration timeout) {
        this(jwksUri, minRefreshInterval, timeout,
                HttpClient.newBuilder().connectTimeout(timeout).build(), Clock.systemUTC());
    }

    McpJwksKeyProvider(String jwksUri, Duration minRefreshInterval, Duration timeout,
                       HttpClient httpClient, Clock clock) {
        this.jwksUri = URI.create(jwksUri);
        this.minRefreshInterval = minRefreshInterval;
        this.timeout = timeout;
        this.httpClient = httpClient;
        this.clock = clock;
    }

    @Override
    public RSAPublicKey getPublicKeyById(String keyId) {
        if (keyId == null) {
            return null;
        }
        RSAPublicKey key = keys.get(keyId);
        return key != null ? key : loadKey(keyId);
    }

    /** Quem chega durante a leitura do JWKS espera por ela, em vez de ser recusado sem chave. */
    private synchronized RSAPublicKey loadKey(String keyId) {
        RSAPublicKey key = keys.get(keyId);
        if (key == null && refreshAllowed()) {
            refresh();
            key = keys.get(keyId);
        }
        return key;
    }

    @Override
    public RSAPrivateKey getPrivateKey() {
        return null;
    }

    @Override
    public String getPrivateKeyId() {
        return null;
    }

    private boolean refreshAllowed() {
        Instant now = clock.instant();
        if (now.isBefore(lastRefresh.plus(minRefreshInterval))) {
            return false;
        }
        lastRefresh = now;
        return true;
    }

    private void refresh() {
        try {
            HttpRequest request = HttpRequest.newBuilder(jwksUri).timeout(timeout).GET().build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                log.warn("MCP JWKS {} returned {}", jwksUri, response.statusCode());
                return;
            }
            JsonNode root = objectMapper.readTree(response.body());
            int loaded = 0;
            for (JsonNode jwk : root.path("keys")) {
                if (!"RSA".equals(jwk.path("kty").asText()) || !jwk.hasNonNull("kid")) {
                    continue;
                }
                String use = jwk.path("use").asText("sig");
                if (!"sig".equals(use)) {
                    continue;
                }
                keys.put(jwk.get("kid").asText(), toPublicKey(jwk.path("n").asText(), jwk.path("e").asText()));
                loaded++;
            }
            log.info("MCP JWKS loaded {} key(s) from {}", loaded, jwksUri);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("MCP JWKS read interrupted");
        } catch (Exception e) {
            log.warn("MCP JWKS read failed from {}: {}", jwksUri, e.getMessage());
        }
    }

    static RSAPublicKey toPublicKey(String modulus, String exponent) throws Exception {
        Base64.Decoder decoder = Base64.getUrlDecoder();
        BigInteger n = new BigInteger(1, decoder.decode(modulus));
        BigInteger e = new BigInteger(1, decoder.decode(exponent));
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
    }
}
