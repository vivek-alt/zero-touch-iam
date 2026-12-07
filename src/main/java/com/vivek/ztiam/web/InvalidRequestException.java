package com.vivek.ztiam.web;

/** Maps to HTTP 400 with a problem+json body. */
public class InvalidRequestException extends RuntimeException {

    private final String title;

    public InvalidRequestException(String title, String detail) {
        super(detail);
        this.title = title;
    }

    public String getTitle() {
        return title;
    }
}
