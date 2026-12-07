package com.vivek.ztiam.web;

/** Maps to HTTP 409 with a problem+json body. */
public class ConflictException extends RuntimeException {

    private final String title;

    public ConflictException(String title, String detail) {
        super(detail);
        this.title = title;
    }

    public String getTitle() {
        return title;
    }
}
