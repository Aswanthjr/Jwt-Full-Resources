package com.springApp.Jwt.Controllers;

import com.springApp.Jwt.Security.JwtUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.Set;

@RestController
@RequestMapping(value = "/api")
public class UserController {

    private final JwtUtils jwtUtils;

    @Autowired
    public UserController(JwtUtils jwtUtils) {
        this.jwtUtils = jwtUtils;
    }

    @Value("${role.admin}")
    private String roleAdmin;

    @Value("${role.user}")
    private String roleUser;

    @GetMapping("/protected-data")
    public ResponseEntity<String> getProtectedData(@RequestHeader("Authorization") String token){
        if(token !=null && token.startsWith("Bearer")){
            String jwtToken = token.substring(7);

            try{
                if(jwtUtils.validateToken(jwtToken)){
                    String username = jwtUtils.extractUsername(jwtToken);

                    Set<String> roles = jwtUtils.extractRoles(jwtToken);

                    if(roles.contains(roleAdmin)){
                        return ResponseEntity.ok("Welcome "+ username + " Here is the " + roles + "Specification Data");
                    }
                    else if(roles.contains(roleUser)){
                        return ResponseEntity.ok("Welcome "+ username + " Here is the " + roles + "Specification Data");
                    }
                    else {
                        return ResponseEntity.status(403).body("Access Denied You Don't Have the necessary role");
                    }
                }
            }catch (Exception ex){
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Invalid Token");
            }
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Authorization header is missing or invalid");
    }
}
