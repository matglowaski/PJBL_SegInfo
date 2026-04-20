package com.pucpr;

import com.pucpr.handlers.AuthHandler;
import com.pucpr.repository.UsuarioRepository;
import com.pucpr.service.JwtService;
import com.sun.net.httpserver.Filter;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;

public class Main {
    public static void main(String[] args) throws IOException {

        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);

        UsuarioRepository repository = new UsuarioRepository();
        JwtService jwtService = new JwtService();
        AuthHandler authHandler = new AuthHandler(repository, jwtService);

        // Filtro global de CORS — necessário para o frontend em outra porta conseguir chamar a API
        Filter corsFilter = new Filter() {
            @Override
            public void doFilter(HttpExchange exchange, Chain chain) throws IOException {
                exchange.getResponseHeaders().set("Access-Control-Allow-Origin",  "*");
                exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
                exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
                exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");

                if ("OPTIONS".equals(exchange.getRequestMethod())) {
                    exchange.sendResponseHeaders(204, -1);
                    return;
                }
                chain.doFilter(exchange);
            }

            @Override
            public String description() { return "CORS Filter"; }
        };

        var register = server.createContext("/api/auth/register", authHandler::handleRegister);
        var login    = server.createContext("/api/auth/login",    authHandler::handleLogin);

        register.getFilters().add(corsFilter);
        login.getFilters().add(corsFilter);

        server.setExecutor(null);
        System.out.println("=== Servidor iniciado na porta 8080 ===");
        System.out.println("POST http://localhost:8080/api/auth/register");
        System.out.println("POST http://localhost:8080/api/auth/login");
        server.start();
    }
}