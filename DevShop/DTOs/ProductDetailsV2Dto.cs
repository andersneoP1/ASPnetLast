namespace DevShop.DTOs;

public sealed record ProductDetailsV2Dto(
    ProductDetailsV2 Product,
    ProductPricingV2 Pricing,
    ProductAvailabilityV2 Availability);

public sealed record ProductDetailsV2(
    int Id, string Name, string? Description, string? ImageUrl, ProductCategoryV2 Category);

public sealed record ProductCategoryV2(int Id, string? Name);

public sealed record ProductPricingV2(decimal Value, string Currency);

public sealed record ProductAvailabilityV2(bool InStock, int Quantity);
