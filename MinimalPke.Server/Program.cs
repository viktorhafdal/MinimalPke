using MinimalPke.Server.Services;
using MinimalPke.Server.Services.Interfaces;

var builder = WebApplication.CreateBuilder(args);
var services = builder.Services;

services.AddScoped<IApiEncryptionService, ApiEncryptionService>();

services.AddControllers();

var app = builder.Build();

app.MapControllers();
app.MapGet("/", () => "Hello World!");

app.Run();
