/* Fixed, non-interactive Linux-PAM probe for the isolated test service. */
#define _POSIX_C_SOURCE 200809L
#include <security/pam_appl.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int refuse_conversation(int count, const struct pam_message **messages,
                               struct pam_response **responses, void *data)
{
    (void)count;
    (void)messages;
    (void)data;
    if (responses != NULL)
        *responses = NULL;
    return PAM_CONV_ERR;
}

int main(int argc, char **argv)
{
    const char allowed[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-";
    if (geteuid() != 0 || argc != 2)
        return 2;
    const char *user = argv[1];
    size_t length = strnlen(user, 65);
    if (length == 0 || length > 64 || user[0] == '-' || strspn(user, allowed) != length)
        return 2;

    /* A missing isolated stack would make libpam fall back to "other". */
    struct stat stack;
    if (lstat("/etc/pam.d/pam-manager-test", &stack) != 0 || !S_ISREG(stack.st_mode) ||
        stack.st_uid != 0 || stack.st_gid != 0 || stack.st_nlink != 1 ||
        (stack.st_mode & 07022) != 0)
        return 2;

    const struct pam_conv conversation = { refuse_conversation, NULL };
    pam_handle_t *handle = NULL;
    int status = pam_start("pam-manager-test", user, &conversation, &handle);
    if (status != PAM_SUCCESS)
        return 2;
    status = pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
    if (pam_end(handle, status) != PAM_SUCCESS)
        return 2;
    return status == PAM_SUCCESS ? 0 : 1;
}
