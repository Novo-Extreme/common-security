package br.com.vonex.common.security.service;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class McpJwksConcurrencyTest {

    /** Pod recem iniciado: as chamadas que chegam durante a leitura do JWKS esperam a chave. */
    @Test
    void requestsDuringTheFirstLoadWaitForTheKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        RSAPublicKey key = (RSAPublicKey) generator.generateKeyPair().getPublic();
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        byte[] body = ("{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\""
                + encoder.encodeToString(key.getModulus().toByteArray()) + "\",\"e\":\""
                + encoder.encodeToString(key.getPublicExponent().toByteArray()) + "\"}]}").getBytes(StandardCharsets.UTF_8);
        AtomicInteger reads = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/jwks", exchange -> {
            reads.incrementAndGet();
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            McpJwksKeyProvider provider = new McpJwksKeyProvider(
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks", Duration.ofMinutes(1), Duration.ofSeconds(5));
            List<Callable<RSAPublicKey>> calls = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                calls.add(() -> provider.getPublicKeyById("k1"));
            }
            for (Future<RSAPublicKey> result : pool.invokeAll(calls)) {
                assertNotNull(result.get());
            }
            assertEquals(1, reads.get());
        } finally {
            pool.shutdownNow();
            server.stop(0);
        }
    }
}
