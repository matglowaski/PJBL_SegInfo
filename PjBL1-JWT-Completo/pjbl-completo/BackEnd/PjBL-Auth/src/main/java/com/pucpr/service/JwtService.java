package com.pucpr.service;

import com.pucpr.model.Usuario;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.util.Date;

public class JwtService {

    // A SECRET_KEY é carregada da variável de ambiente JWT_SECRET.
    // Fallback apenas para desenvolvimento local – nunca hardcode em produção!
    private final String SECRET_KEY;

    public JwtService() {
        String envKey = System.getenv("JWT_SECRET");
        if (envKey != null && envKey.length() >= 32) {
            this.SECRET_KEY = envKey;
        } else {
            // Chave padrão para dev (>= 32 caracteres para HS256)
            this.SECRET_KEY = "chave_desenvolvimento_local_32ch!!";
            System.out.println("[JwtService] AVISO: JWT_SECRET não definida. Usando chave de desenvolvimento.");
        }
    }

    private SecretKey getSigningKey() {
        return Keys.hmacShaKeyFor(SECRET_KEY.getBytes());
    }

    /**
     * Gera um token JWT assinado com HS256.
     * Claims: subject (email), role, iat (emissão), exp (expiração em 15 min).
     */
    public String generateToken(Usuario user) {
        return Jwts.builder()
                .subject(user.getEmail())
                .claim("role", user.getRole())
                .claim("nome", user.getNome())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 900_000)) // 15 min
                .signWith(getSigningKey())
                .compact();
    }

    /**
     * Extrai o e-mail (subject) do token.
     */
    public String extractEmail(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return claims.getSubject();
    }

    /**
     * Valida assinatura e expiração do token.
     * Retorna false se o token for inválido ou expirado.
     */
    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith(getSigningKey())
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (ExpiredJwtException e) {
            System.err.println("[JwtService] Token expirado: " + e.getMessage());
            return false;
        } catch (JwtException e) {
            System.err.println("[JwtService] Token inválido: " + e.getMessage());
            return false;
        } catch (Exception e) {
            System.err.println("[JwtService] Erro ao validar token: " + e.getMessage());
            return false;
        }
    }
}
