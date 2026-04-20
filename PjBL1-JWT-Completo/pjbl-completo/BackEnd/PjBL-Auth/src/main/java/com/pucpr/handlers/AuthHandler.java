package com.pucpr.handlers;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;

import org.mindrot.jbcrypt.BCrypt;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pucpr.model.Usuario;
import com.pucpr.repository.UsuarioRepository;
import com.pucpr.service.JwtService;
import com.sun.net.httpserver.HttpExchange;

public class AuthHandler {
    private final UsuarioRepository repository;
    private final JwtService jwtService;
    private final ObjectMapper mapper = new ObjectMapper();

    public AuthHandler(UsuarioRepository repository, JwtService jwtService) {
        this.repository = repository;
        this.jwtService = jwtService;
    }

    // ─────────────────────────────────────────────
    //  POST /api/auth/login
    // ─────────────────────────────────────────────
    public void handleLogin(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange);

        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }

        if (!"POST".equals(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"erro\":\"Método não permitido.\"}");
            return;
        }

        try {
            // 1. Ler e deserializar o body
            Map<?, ?> body = mapper.readValue(exchange.getRequestBody(), Map.class);
            String email = (String) body.get("email");
            String pass = (String) body.get("password");

            if (email == null || pass == null) {
                sendJson(exchange, 400, "{\"erro\":\"E-mail e senha são obrigatórios.\"}");
                return;
            }

            // 2. Buscar usuário
            Optional<Usuario> optUsuario = repository.findByEmail(email);

            // 3. Validar credenciais com BCrypt
            //    NUNCA usar .equals() para senhas — BCrypt compara hash vs texto puro.
            //    Mensagem genérica para prevenir enumeração de usuários.
            if (optUsuario.isEmpty() || !BCrypt.checkpw(pass, optUsuario.get().getSenhaHash())) {
                sendJson(exchange, 401, "{\"message\":\"E-mail ou senha inválidos.\"}");
                return;
            }

            // 4. Credenciais OK → gerar e retornar o JWT
            String token = jwtService.generateToken(optUsuario.get());
            String resposta = mapper.writeValueAsString(Map.of("token", token));
            sendJson(exchange, 200, resposta);

        } catch (Exception e) {
            System.err.println("[AuthHandler] Erro no login: " + e.getMessage());
            sendJson(exchange, 500, "{\"erro\":\"Erro interno no servidor.\"}");
        }
    }

    // ─────────────────────────────────────────────
    //  POST /api/auth/register
    // ─────────────────────────────────────────────
    public void handleRegister(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange);

        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }

        if (!"POST".equals(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"erro\":\"Método não permitido.\"}");
            return;
        }

        try {
            // 1. Ler e deserializar o body
            Map<?, ?> body = mapper.readValue(exchange.getRequestBody(), Map.class);
            String name  = (String) body.get("name");
            String email = (String) body.get("email");
            String pass = (String) body.get("password");
            String role = (String) body.get("role");
if (role == null) role = "USER";

            if (name == null || email == null || pass == null) {
                sendJson(exchange, 400, "{\"erro\":\"Nome, e-mail e senha são obrigatórios.\"}");
                return;
            }

            // 2. Verificar se e-mail já existe
            if (repository.findByEmail(email).isPresent()) {
                sendJson(exchange, 400, "{\"message\":\"E-mail já cadastrado.\"}");
                return;
            }

            // 3. Hash da senha com BCrypt (fator de custo 12)
            //    O salt é gerado automaticamente pelo BCrypt.gensalt(12).
            //    Isso protege contra ataques de Rainbow Table.
            String senhaHash = BCrypt.hashpw(pass, BCrypt.gensalt(12));

            // 4. Persistir novo usuário (com hash, nunca a senha em texto claro)
            Usuario novoUsuario = new Usuario(name, email, senhaHash, role);
            repository.save(novoUsuario);

            sendJson(exchange, 201, "{\"mensagem\":\"Usuário cadastrado com sucesso.\"}");

        } catch (IllegalArgumentException e) {
            sendJson(exchange, 400, "{\"erro\":\"" + e.getMessage() + "\"}");
        } catch (Exception e) {
            System.err.println("[AuthHandler] Erro no cadastro: " + e.getMessage());
            sendJson(exchange, 500, "{\"erro\":\"Erro interno no servidor.\"}");
        }
    }

    // ─────────────────────────────────────────────
    //  Helpers
    // ─────────────────────────────────────────────

    /** Adiciona headers CORS para permitir requisições do Frontend. */
    private void addCorsHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin",  "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
    }

    /** Serializa e envia uma resposta JSON com o status HTTP informado. */
    private void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
