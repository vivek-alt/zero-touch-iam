package com.vivek.ztiam.web;

import java.util.List;
import java.util.function.Function;
import org.springframework.data.domain.Page;

/**
 * Stable pagination envelope (avoids leaking Spring's {@code Page} serialization).
 */
public record PagedResponse<T>(List<T> content, int page, int size, long totalElements, int totalPages) {

    public static <E, T> PagedResponse<T> from(Page<E> source, Function<E, T> mapper) {
        return new PagedResponse<>(
                source.getContent().stream().map(mapper).toList(),
                source.getNumber(),
                source.getSize(),
                source.getTotalElements(),
                source.getTotalPages());
    }

    public static <T> PagedResponse<T> of(List<T> content, int page, int size) {
        return new PagedResponse<>(content, page, size, content.size(), 1);
    }
}
