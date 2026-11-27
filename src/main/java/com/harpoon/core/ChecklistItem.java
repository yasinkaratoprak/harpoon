package com.harpoon.core;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.TreeSet;

/**
 * WSTG kontrol listesindeki tek bir test maddesi.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class ChecklistItem {

    private final String id;
    private final String title;
    private final String category;
    private volatile ChecklistStatus status;
    private volatile String note;
    private final List<Long> linkedHistoryIds = new ArrayList<>();

    @JsonCreator
    public ChecklistItem(
            @JsonProperty("id") String id,
            @JsonProperty("title") String title,
            @JsonProperty("category") String category,
            @JsonProperty("status") ChecklistStatus status,
            @JsonProperty("note") String note,
            @JsonProperty("linkedHistoryIds") List<Long> linkedHistoryIds) {
        this.id = Objects.requireNonNull(id, "id");
        this.title = title == null ? "" : title;
        this.category = category == null ? "" : category;
        this.status = status == null ? ChecklistStatus.NOT_STARTED : status;
        this.note = note == null ? "" : note;
        if (linkedHistoryIds != null) {
            this.linkedHistoryIds.addAll(new TreeSet<>(linkedHistoryIds));
        }
    }

    public ChecklistItem(String id, String title, String category) {
        this(id, title, category, ChecklistStatus.NOT_STARTED, "", List.of());
    }

    public String getId() {
        return id;
    }

    public String getTitle() {
        return title;
    }

    public String getCategory() {
        return category;
    }

    public ChecklistStatus getStatus() {
        return status;
    }

    public void setStatus(ChecklistStatus status) {
        this.status = status == null ? ChecklistStatus.NOT_STARTED : status;
    }

    public String getNote() {
        return note;
    }

    public void setNote(String note) {
        this.note = note == null ? "" : note;
    }

    public List<Long> getLinkedHistoryIds() {
        synchronized (linkedHistoryIds) {
            return List.copyOf(linkedHistoryIds);
        }
    }

    public void setLinkedHistoryIds(List<Long> ids) {
        synchronized (linkedHistoryIds) {
            linkedHistoryIds.clear();
            if (ids != null) {
                linkedHistoryIds.addAll(new TreeSet<>(ids));
            }
        }
    }

    public boolean addLinkedHistoryId(long id) {
        synchronized (linkedHistoryIds) {
            if (!linkedHistoryIds.contains(id)) {
                linkedHistoryIds.add(id);
                Collections.sort(linkedHistoryIds);
                return true;
            }
            return false;
        }
    }

    public boolean removeLinkedHistoryId(long id) {
        synchronized (linkedHistoryIds) {
            return linkedHistoryIds.remove(Long.valueOf(id));
        }
    }

    public String linkedHistoryIdsDisplay() {
        List<Long> ids = getLinkedHistoryIds();
        if (ids.isEmpty()) {
            return "-";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ids.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append('#').append(ids.get(i));
        }
        return sb.toString();
    }
}
