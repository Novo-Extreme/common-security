package br.com.vonex.common.security.config.filter;

import br.com.vonex.common.security.dto.UserContext;
import br.com.vonex.common.security.service.JwtTokenValidator;
import br.com.vonex.common.security.service.McpRouteAllowlist;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.stream.Collectors;

@Slf4j
public class SecurityFilter extends OncePerRequestFilter {

    private final JwtTokenValidator jwtTokenValidator;
    private final McpRouteAllowlist mcpRouteAllowlist;

    public SecurityFilter(JwtTokenValidator jwtTokenValidator) {
        this(jwtTokenValidator, null);
    }

    /**
     * @param mcpRouteAllowlist rotas em que o token do MCP vale; {@code null} = nenhuma.
     */
    public SecurityFilter(JwtTokenValidator jwtTokenValidator, McpRouteAllowlist mcpRouteAllowlist) {
        this.jwtTokenValidator = jwtTokenValidator;
        this.mcpRouteAllowlist = mcpRouteAllowlist;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            log.debug("OPTIONS request - skipping authentication");
            filterChain.doFilter(request, response);
            return;
        }

        String authHeader = request.getHeader("Authorization");

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            try {
                String token = jwtTokenValidator.extractTokenFromHeader(authHeader);
                UserContext userContext = jwtTokenValidator.validateAndExtractContext(token);

                if (jwtTokenValidator.isMcpToken(token)
                        && (mcpRouteAllowlist == null || !mcpRouteAllowlist.allows(request))) {
                    log.warn("MCP token refused on {} {} (user {})",
                            request.getMethod(), request.getRequestURI(), userContext.getUserId());
                    writeMcpRouteDenied(response);
                    return;
                }

                var authorities = userContext.getPermissions().isEmpty()
                        ? userContext.getRoles().stream()
                            .map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                            .collect(Collectors.toList())
                        : userContext.getPermissions().stream()
                            .map(SimpleGrantedAuthority::new)
                            .collect(Collectors.toList());

                var authentication = new UsernamePasswordAuthenticationToken(
                        userContext.getLogin(),
                        null,
                        authorities
                );

                SecurityContextHolder.getContext().setAuthentication(authentication);

                log.debug("User authenticated: {}", userContext.getLogin());

            } catch (Exception e) {
                log.error("Error authenticating user: {}", e.getMessage());
            }
        }

        filterChain.doFilter(request, response);
    }

    private static void writeMcpRouteDenied(HttpServletResponse response) throws IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write("{\"error\": \"Rota nao liberada para o MCP\"}");
    }
}
