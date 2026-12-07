package com.vivek.ztiam.security;

import com.vivek.ztiam.role.Role;
import com.vivek.ztiam.user.User;
import com.vivek.ztiam.user.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Loads directory users and exposes their RBAC roles as {@code ROLE_<NAME>} authorities.
 */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository users;

    public CustomUserDetailsService(UserRepository users) {
        this.users = users;
    }

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = users.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("No user named '" + username + "'"));
        String[] authorities = user.getRoles().stream()
                .map(role -> "ROLE_" + Role.normalize(role.getName()))
                .sorted()
                .toArray(String[]::new);
        return org.springframework.security.core.userdetails.User.builder()
                .username(user.getUsername())
                .password(user.getPasswordHash())
                .disabled(!user.isEnabled())
                .authorities(authorities)
                .build();
    }
}
