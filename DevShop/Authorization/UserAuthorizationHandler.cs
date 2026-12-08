using System.Security.Claims;
using DevShop.Models;
using Microsoft.AspNetCore.Authorization;

namespace DevShop.Authorization;

public sealed class UserAuthorizationHandler : AuthorizationHandler<SameOwnerOrAdminRequirement, User>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        SameOwnerOrAdminRequirement requirement,
        User resource)
    {
        var userId = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
        var isOwner = int.TryParse(userId, out var id) && id == resource.IdUsers;
        if (context.User.HasClaim("isActive", "true") && (isOwner || context.User.IsInRole("Admin")))
        {
            context.Succeed(requirement);
        }
        return Task.CompletedTask;
    }
}
