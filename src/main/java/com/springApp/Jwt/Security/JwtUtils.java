package com.springApp.Jwt.Security;

import com.springApp.Jwt.Entities.Role;
import com.springApp.Jwt.Entities.User;
import com.springApp.Jwt.Repositories.UserRepo;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Optional;
import java.util.Set;

@Component
public class JwtUtils {

    //generate secret key
    private static final SecretKey SECRET_KEY = Keys.secretKeyFor(SignatureAlgorithm.HS512);

    //expiration time
    private final int jwtExpirationMs = 3600000;

    private final UserRepo userRepo;

    @Autowired
    public JwtUtils(UserRepo userRepo) {
        this.userRepo = userRepo;
    }

    //generate token
    public String generateToken(String username){
        Optional<User> user = userRepo.findByUsername(username);
        if (user.isEmpty()) {
            throw new RuntimeException("User not found");
        }
        Set<Role> roles = user.get().getRoles();
        return Jwts.builder()
                .subject(username)
                .claim("roles", roles)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + jwtExpirationMs))
                .signWith(SECRET_KEY)
                .compact();
    }

    //extract username
    public String extractUsername(String token){
        return Jwts.parser()
                .verifyWith(SECRET_KEY)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .getSubject();
    }

    //extract roles
    public Set<String> extractRoles(String token){
        String roles =  Jwts.parser()
                .verifyWith(SECRET_KEY)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .getSubject();
        return Set.of(roles);
    }

    //token Validation
    public boolean validateToken(String token){
        try{
            Jwts.parser().verifyWith(SECRET_KEY)
                    .build()
                    .parseSignedClaims(token);
            return true;
        }catch (JwtException | IllegalArgumentException ex){
            System.out.println(ex);
            return false;
        }
    }
}
