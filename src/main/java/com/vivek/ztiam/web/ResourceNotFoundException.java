package com.vivek.ztiam.web;

/** Maps to HTTP 404 with a problem+json body. */
public class ResourceNotFoundException extends RuntimeException {

    private final String title;

    public ResourceNotFoundException(String title, String detail) {
        super(detail);
        this.title = title;
    }

    public String getTitle() {
        return title;
    }
}
