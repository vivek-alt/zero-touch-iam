package com.vivek.ztiam.webhook;

import com.vivek.ztiam.webhook.WebhookService.CreatedWebhook;
import com.vivek.ztiam.webhook.WebhookService.WebhookDeliveryView;
import com.vivek.ztiam.webhook.WebhookService.WebhookSubscriptionView;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Admin API for outbound webhook subscriptions and their delivery log (ADMIN by policy).
 */
@RestController
@RequestMapping("/api/admin/webhooks")
public class WebhookController {

    private final WebhookService webhooks;

    public WebhookController(WebhookService webhooks) {
        this.webhooks = webhooks;
    }

    @GetMapping
    public List<WebhookSubscriptionView> list() {
        return webhooks.list();
    }

    @PostMapping
    public ResponseEntity<CreatedWebhook> create(@Valid @RequestBody CreateWebhookRequest request) {
        CreatedWebhook created = webhooks.create(request.url(), request.description(), request.events());
        return ResponseEntity
                .created(URI.create("/api/admin/webhooks/" + created.subscription().id()))
                .body(created);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable UUID id) {
        webhooks.delete(id);
    }

    @PostMapping("/{id}/test")
    public ResponseEntity<WebhookDeliveryView> test(@PathVariable UUID id) {
        return ResponseEntity.accepted().body(webhooks.enqueueTest(id));
    }

    @GetMapping("/{id}/deliveries")
    public List<WebhookDeliveryView> deliveries(@PathVariable UUID id,
                                               @RequestParam(defaultValue = "20") int limit) {
        return webhooks.deliveries(id, limit);
    }

    @PostMapping("/{id}/deliveries/{deliveryId}/retry")
    public ResponseEntity<WebhookDeliveryView> retry(@PathVariable UUID id,
                                                     @PathVariable UUID deliveryId) {
        return ResponseEntity.accepted().body(webhooks.retry(id, deliveryId));
    }

    public record CreateWebhookRequest(
            @NotBlank @Size(max = 1024) String url,
            @Size(max = 255) String description,
            @Size(max = 255) String events) {
    }
}
