#ifndef LOGGING_H
#define LOGGING_H

#include <stdio.h>

typedef enum {
    LOG_INFO,
    LOG_WARN,
    LOG_ERROR,
    LOG_ALERT
} log_level_t;

/* Initialize logging subsystem. Opens log files and prepares mutex.
 * Returns 0 on success, -1 on failure. */
int  logging_init(const char *main_log_path, const char *security_log_path);

/* Shut down logging subsystem. Flushes and closes files. */
void logging_shutdown(void);

/* Write a formatted message to the main log (thread-safe). */
void log_msg(log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/* Write a formatted alert to both the main log and the security log. */
void log_alert(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

#endif /* LOGGING_H */
