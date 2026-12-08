using Asp.Versioning.ApiExplorer;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace DevShop.Swagger;

public sealed class ConfigureVersionedSwagger(IApiVersionDescriptionProvider versions)
    : IConfigureOptions<SwaggerGenOptions>
{
    public void Configure(SwaggerGenOptions options)
    {
        foreach (var version in versions.ApiVersionDescriptions)
        {
            options.SwaggerDoc(version.GroupName, new OpenApiInfo
            {
                Title = "DevShop REST API",
                Version = version.ApiVersion.ToString()
            });
        }

        // ApiExplorer assigns each versioned action to its document before Swagger groups
        // operations by path and HTTP method. Duplicate routes within a document still fail.
        options.DocInclusionPredicate((document, description) =>
            description.GroupName is null || description.GroupName == document);
    }
}
