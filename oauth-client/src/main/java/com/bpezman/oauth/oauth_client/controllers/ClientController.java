package com.bpezman.oauth.oauth_client.controllers;

import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;


@RestController
public class ClientController {

    @GetMapping("/hello")
    public ResponseEntity <String> hello () {
        return ResponseEntity.ok("Hello, World!");
    }

    @GetMapping("/authorized")
    public Map<String,String> authorize(@RequestParam String code) {
        return Collections.singletonMap("authorization code: ", code);
    }
      
}
