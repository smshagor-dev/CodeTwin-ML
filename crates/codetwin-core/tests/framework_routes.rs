//! Stage 6: Spring Boot + NestJS route extraction through the real
//! `ProjectIndexService`, with A/B/C rescans and historical immutability.

use codetwin_core::{route_snapshot, Database, ProjectIndexService};
use std::fs;

fn routes(db: &Database, project: &str, run: &str) -> Vec<String> {
    route_snapshot::route_members(db.connection(), project, run)
        .unwrap()
        .into_iter()
        .map(|m| format!("{} {}", m.http_method, m.path_template))
        .collect()
}

#[test]
fn spring_controller_routes_are_indexed_with_rescan_and_history() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("UserController.java"),
        "@RestController\n@RequestMapping(\"/api/users\")\npublic class UserController {\n    @GetMapping(\"/{id}\")\n    public Object get(Long id) { return null; }\n\n    @PostMapping\n    public void create() {}\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();
    let a_routes = routes(&db, &a.project_id, &a.run_id);
    assert!(
        a_routes.contains(&"GET /api/users/{id}".to_string()),
        "spring GET: {a_routes:?}"
    );
    assert!(
        a_routes.contains(&"POST /api/users".to_string()),
        "spring POST: {a_routes:?}"
    );

    // Rescan B: replace the GET handler with a DELETE one.
    fs::write(
        dir.path().join("UserController.java"),
        "@RestController\n@RequestMapping(\"/api/users\")\npublic class UserController {\n    @DeleteMapping(\"/{id}\")\n    public void remove(Long id) {}\n\n    @PostMapping\n    public void create() {}\n}\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let b_routes = routes(&db, &b.project_id, &b.run_id);
    assert!(
        b_routes.contains(&"DELETE /api/users/{id}".to_string()),
        "spring DELETE after rescan: {b_routes:?}"
    );
    assert!(
        !b_routes.contains(&"GET /api/users/{id}".to_string()),
        "the removed GET is gone from B"
    );

    // Historical run A is immutable.
    let a_again = routes(&db, &a.project_id, &a.run_id);
    assert!(
        a_again.contains(&"GET /api/users/{id}".to_string()),
        "run A route history unchanged"
    );
}

#[test]
fn nestjs_controller_routes_are_indexed() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("users.controller.ts"),
        "@Controller('users')\nexport class UsersController {\n  @Get(':id')\n  findOne(id: string) { return id; }\n\n  @Post()\n  create() {}\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let r = routes(&db, &run.project_id, &run.run_id);
    assert!(
        r.contains(&"GET /users/:id".to_string()),
        "nestjs GET: {r:?}"
    );
    assert!(r.contains(&"POST /users".to_string()), "nestjs POST: {r:?}");
}

#[test]
fn aspnet_controller_routes_are_indexed_with_rescan_and_history() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("UsersController.cs"),
        "[ApiController]\n[Route(\"api/[controller]\")]\npublic class UsersController : ControllerBase {\n    [HttpGet(\"{id}\")]\n    public IActionResult Get(int id) { return Ok(); }\n\n    [HttpPost]\n    public IActionResult Create() { return Ok(); }\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();
    let a_routes = routes(&db, &a.project_id, &a.run_id);
    assert!(
        a_routes.contains(&"GET /api/users/{id}".to_string()),
        "aspnet GET: {a_routes:?}"
    );
    assert!(
        a_routes.contains(&"POST /api/users".to_string()),
        "aspnet POST: {a_routes:?}"
    );

    // Rescan B: swap the GET for a DELETE.
    fs::write(
        dir.path().join("UsersController.cs"),
        "[ApiController]\n[Route(\"api/[controller]\")]\npublic class UsersController : ControllerBase {\n    [HttpDelete(\"{id}\")]\n    public IActionResult Remove(int id) { return Ok(); }\n\n    [HttpPost]\n    public IActionResult Create() { return Ok(); }\n}\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let b_routes = routes(&db, &b.project_id, &b.run_id);
    assert!(
        b_routes.contains(&"DELETE /api/users/{id}".to_string()),
        "aspnet DELETE: {b_routes:?}"
    );
    assert!(
        !b_routes.contains(&"GET /api/users/{id}".to_string()),
        "removed GET gone from B"
    );

    let a_again = routes(&db, &a.project_id, &a.run_id);
    assert!(
        a_again.contains(&"GET /api/users/{id}".to_string()),
        "run A immutable"
    );
}

#[test]
fn rails_routes_rb_is_indexed_with_namespace_and_resources() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("config")).unwrap();
    fs::write(
        dir.path().join("config/routes.rb"),
        "Rails.application.routes.draw do\n  resources :users\n  namespace :admin do\n    resources :reports\n  end\n  get '/login', to: 'sessions#new'\nend\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let r = routes(&db, &run.project_id, &run.run_id);
    assert!(r.contains(&"GET /users".to_string()), "rails index: {r:?}");
    assert!(
        r.contains(&"DELETE /users/:id".to_string()),
        "rails destroy: {r:?}"
    );
    assert!(
        r.contains(&"GET /admin/reports".to_string()),
        "rails namespaced: {r:?}"
    );
    assert!(
        r.contains(&"GET /login".to_string()),
        "rails verb route: {r:?}"
    );
}

#[test]
fn plain_java_class_contributes_no_routes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Helper.java"),
        "public class Helper {\n    public void run() {}\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    assert!(
        routes(&db, &run.project_id, &run.run_id).is_empty(),
        "a non-controller class yields no routes"
    );
}
