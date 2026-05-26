package com.springApp.Jwt.Controllers;

import com.springApp.Jwt.Dto.RegisterRequest;
import com.springApp.Jwt.Entities.Role;
import com.springApp.Jwt.Entities.User;
import com.springApp.Jwt.Repositories.RoleRepo;
import com.springApp.Jwt.Repositories.UserRepo;
import com.springApp.Jwt.Security.JwtUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

@RestController
@RequestMapping(value = "/auth")
public class AuthController {

    private final UserRepo userRepo;
    private final AuthenticationManager authenticationManager;
    private final JwtUtils jwtUtils;
    private final PasswordEncoder passwordEncoder;
    private final RoleRepo roleRepo;

    @Autowired
    public AuthController(UserRepo userRepo, AuthenticationManager authenticationManager, JwtUtils jwtUtils, PasswordEncoder passwordEncoder, RoleRepo roleRepo) {
        this.userRepo = userRepo;
        this.authenticationManager = authenticationManager;
        this.jwtUtils = jwtUtils;
        this.passwordEncoder = passwordEncoder;
        this.roleRepo = roleRepo;
    }

    //Register User
    @PostMapping(path = "/register")
    public ResponseEntity<String> register(@RequestBody RegisterRequest registerRequest){
        //check if alredy exsist
        if(userRepo.findByUsername(registerRequest.getUsername()).isPresent()){
            return ResponseEntity.badRequest().body("username already taken");
        }
        User user = new User();
        user.setUsername(registerRequest.getUsername());
        String password = passwordEncoder.encode(registerRequest.getPassword());
        user.setPassword(password);
        Set<Role> roles = new HashSet<>();
        for (String rolename : registerRequest.getRoles()){
            Role role = roleRepo.findByName(rolename);
            roles.add(role);
        }
        user.setRoles(roles);
        userRepo.save(user);
        return ResponseEntity.ok("User Registered Successfully");
    }

    @PostMapping(path = "/login")
    public ResponseEntity<String> login(@RequestBody User user){
        try{
            authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(user.getUsername(),user.getPassword()));
        }catch (Exception ex){
            System.out.println(ex);
        }
        String token = jwtUtils.generateToken(user.getUsername());
        return ResponseEntity.ok(token);
    }
}
