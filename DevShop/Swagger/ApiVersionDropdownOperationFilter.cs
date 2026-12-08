using System.Linq;
using System.Text.Json.Nodes;
using Asp.Versioning;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.ApiExplorer;
using Microsoft.OpenApi;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace DevShop.Swagger;

public sealed class ApiVersionDropdownOperationFilter : IOperationFilter
{
    public void Apply(OpenApiOperation operation, OperationFilterContext context)
    {
        var description = context.ApiDescription;
        var metadata = description.ActionDescriptor.GetApiVersionMetadata();
        var documentVersion = description.GetApiVersion();
        if (metadata.IsApiVersionNeutral || documentVersion is null ||
            operation.Parameters?.FirstOrDefault(p =>
                p.Name == "api-version" && p.In == ParameterLocation.Query) is not OpenApiParameter parameter)
        {
            return;
        }

        var versions = metadata.Map(ApiVersionMapping.Explicit).DeclaredApiVersions;
        parameter.Description = "Версия REST API.";
        parameter.Required = true;
        parameter.Schema = new OpenApiSchema
        {
            Type = JsonSchemaType.String,
            Default = JsonValue.Create(documentVersion.ToString()),
            Enum = (versions.Count == 0 ? new[] { documentVersion } : versions)
                .Select(version => (JsonNode)JsonValue.Create(version.ToString()))
                .ToList()
        };
    }
}
