using DevShop.Models;
using Microsoft.AspNetCore.Identity;

namespace DevShop.Services;

public sealed class ShopPasswordHasher : PasswordHasher<User>
{
    public override PasswordVerificationResult VerifyHashedPassword(User user, string hashedPassword, string providedPassword)
    {
        try
        {
            if (hashedPassword.StartsWith("$2", StringComparison.Ordinal))
            {
                return BCrypt.Net.BCrypt.Verify(providedPassword, hashedPassword)
                    ? PasswordVerificationResult.SuccessRehashNeeded
                    : PasswordVerificationResult.Failed;
            }

            return base.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
        catch (Exception exception) when (exception is FormatException or BCrypt.Net.SaltParseException or ArgumentException)
        {
            return PasswordVerificationResult.Failed;
        }
    }
}
