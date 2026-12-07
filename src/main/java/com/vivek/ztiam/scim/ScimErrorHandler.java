package com.vivek.ztiam.scim;

import com.vivek.ztiam.web.ConflictException;
import com.vivek.ztiam.web.InvalidRequestException;
import com.vivek.ztiam.web.ResourceNotFoundException;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

/**
 * Reports failures from the SCIM endpoints with the SCIM error envelope
 * ({@code urn:ietf:params:scim:api:messages:2.0:Error}) instead of RFC 9457 problem+json, so IdP
 * clients can read {@code scimType}. Scoped to the SCIM controllers only.
 */
@RestControllerAdvice(assignableTypes = {
        ScimUserController.class, ScimGroupController.class, ScimDiscoveryController.class})
public class ScimErrorHandler {

    @ExceptionHandler(ScimException.class)
    public ResponseEntity<Map<String, Object>> handleScim(ScimException ex) {
        return error(ex.status(), ex.scimType(), ex.getMessage());
    }

    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<Map<String, Object>> handleNotFound(ResourceNotFoundException ex) {
        return error(HttpStatus.NOT_FOUND, null, ex.getMessage());
    }

    @ExceptionHandler(ConflictException.class)
    public ResponseEntity<Map<String, Object>> handleConflict(ConflictException ex) {
        return error(HttpStatus.CONFLICT, "uniqueness", ex.getMessage());
    }

    @ExceptionHandler(InvalidRequestException.class)
    public ResponseEntity<Map<String, Object>> handleInvalid(InvalidRequestException ex) {
        return error(HttpStatus.BAD_REQUEST, "invalidValue", ex.getMessage());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadable(HttpMessageNotReadableException ex) {
        return error(HttpStatus.BAD_REQUEST, "invalidSyntax", "The request body is not valid JSON.");
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, Object>> handleTypeMismatch(MethodArgumentTypeMismatchException ex) {
        return error(HttpStatus.BAD_REQUEST, "invalidValue",
                "'" + ex.getValue() + "' is not a valid value for '" + ex.getName() + "'.");
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String scimType, String detail) {
        Map<String, Object> body = ScimValues.newMap();
        body.put("schemas", List.of(ScimConstants.ERROR));
        if (scimType != null) {
            body.put("scimType", scimType);
        }
        body.put("detail", detail == null ? status.getReasonPhrase() : detail);
        body.put("status", String.valueOf(status.value()));
        return ResponseEntity.status(status)
                .contentType(MediaType.valueOf(ScimConstants.MEDIA_TYPE))
                .body(body);
    }
}
