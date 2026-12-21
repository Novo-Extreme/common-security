package br.com.vonex.common.security.service;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.util.AntPathMatcher;

import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Rotas em que o token do MCP vale. Cada entrada e {@code "METODO /caminho"}, sem o context path do
 * servico, com padroes Ant. Rota fora da lista recusa o token do MCP, mesmo que o usuario tenha
 * permissao para ela na tela.
 */
public class McpRouteAllowlist {

    record Route(String method, String pattern) {
    }

    private final AntPathMatcher matcher = new AntPathMatcher();
    private final List<Route> routes;

    public McpRouteAllowlist(List<String> entries) {
        this.routes = entries == null ? List.of() : entries.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(entry -> !entry.isEmpty())
                .map(McpRouteAllowlist::parse)
                .toList();
    }

    static Route parse(String entry) {
        String[] parts = entry.split("\\s+");
        if (parts.length != 2 || !parts[1].startsWith("/")) {
            throw new IllegalArgumentException("Invalid security.mcp.allowed-routes entry: '" + entry
                    + "' (expected 'METHOD /path')");
        }
        return new Route(parts[0].toUpperCase(Locale.ROOT), parts[1]);
    }

    public boolean allows(HttpServletRequest request) {
        String path = request.getServletPath() + (request.getPathInfo() != null ? request.getPathInfo() : "");
        return allows(request.getMethod(), path);
    }

    public boolean allows(String method, String path) {
        if (method == null || path == null) {
            return false;
        }
        String normalized = path.isEmpty() ? "/"
                : path.length() > 1 && path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        String upperMethod = method.toUpperCase(Locale.ROOT);
        return routes.stream()
                .anyMatch(route -> route.method().equals(upperMethod) && matcher.match(route.pattern(), normalized));
    }

    public int size() {
        return routes.size();
    }
}
