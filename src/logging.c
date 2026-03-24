#include "logging.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

static FILE *log_main_fp;
static FILE *log_security_fp;
static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;

static const char *level_str(log_level_t level)
{
    switch (level) {
    case LOG_INFO:  return "INFO";
    case LOG_WARN:  return "WARN";
    case LOG_ERROR: return "ERROR";
    case LOG_ALERT: return "ALERT";
    }
    return "???";
}

static void timestamp(char *buf, size_t len)
{
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm);
}

int logging_init(const char *main_log_path, const char *security_log_path)
{
    log_main_fp = fopen(main_log_path, "ae"); /* append, close-on-exec */
    if (!log_main_fp) {
        fprintf(stderr, "cannot open log %s: %s\n", main_log_path,
                strerror(errno));
        return -1;
    }
    setlinebuf(log_main_fp);

    log_security_fp = fopen(security_log_path, "ae");
    if (!log_security_fp) {
        fprintf(stderr, "cannot open security log %s: %s\n", security_log_path,
                strerror(errno));
        fclose(log_main_fp);
        log_main_fp = NULL;
        return -1;
    }
    setlinebuf(log_security_fp);

    return 0;
}

void logging_shutdown(void)
{
    pthread_mutex_lock(&log_mutex);
    if (log_main_fp)     { fclose(log_main_fp);     log_main_fp = NULL; }
    if (log_security_fp) { fclose(log_security_fp); log_security_fp = NULL; }
    pthread_mutex_unlock(&log_mutex);
}

void log_msg(log_level_t level, const char *fmt, ...)
{
    char ts[32];
    timestamp(ts, sizeof(ts));

    pthread_mutex_lock(&log_mutex);

    /* Write to main log file */
    if (log_main_fp) {
        fprintf(log_main_fp, "[%s] %s: ", ts, level_str(level));
        va_list ap;
        va_start(ap, fmt);
        vfprintf(log_main_fp, fmt, ap);
        va_end(ap);
        fputc('\n', log_main_fp);
    }

    /* Always echo to stderr (journald captures it) */
    fprintf(stderr, "[%s] %s: ", ts, level_str(level));
    va_list ap2;
    va_start(ap2, fmt);
    vfprintf(stderr, fmt, ap2);
    va_end(ap2);
    fputc('\n', stderr);

    pthread_mutex_unlock(&log_mutex);
}

void log_alert(const char *fmt, ...)
{
    char ts[32];
    timestamp(ts, sizeof(ts));

    pthread_mutex_lock(&log_mutex);

    va_list ap;

    /* Main log */
    if (log_main_fp) {
        fprintf(log_main_fp, "[%s] ALERT: ", ts);
        va_start(ap, fmt);
        vfprintf(log_main_fp, fmt, ap);
        va_end(ap);
        fputc('\n', log_main_fp);
    }

    /* Security log */
    if (log_security_fp) {
        fprintf(log_security_fp, "[%s] ALERTA: POWER-SUPPLaY — ", ts);
        va_start(ap, fmt);
        vfprintf(log_security_fp, fmt, ap);
        va_end(ap);
        fputc('\n', log_security_fp);
    }

    /* stderr */
    fprintf(stderr, "[%s] ALERT: ", ts);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);

    pthread_mutex_unlock(&log_mutex);
}
