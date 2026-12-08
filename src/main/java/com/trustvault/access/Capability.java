package com.trustvault.access;

/**
 * Operations evaluated by Gatekeeper for every document request.
 */
public enum Capability {
    VIEW,
    DOWNLOAD,
    MANAGE
}
